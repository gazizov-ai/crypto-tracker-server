package main

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/golang-jwt/jwt/v5"
	_ "github.com/lib/pq"
	"golang.org/x/crypto/bcrypt"
)

type App struct {
	db         *sql.DB
	jwtSecret  []byte
	currency   string
	cgBaseURL  string
	httpClient *http.Client
	coinCache  CoinCache
}

type CoinCache struct {
	Items      map[string]CoinInfo 
	LastLoaded time.Time
}

type CoinInfo struct {
	ID     string `json:"id"`
	Symbol string `json:"symbol"`
	Name   string `json:"name"`
}

func main() {
	dsn := getenv("DATABASE_URL", "postgres://postgres:postgres@localhost:5432/crypto?sslmode=disable")
	secret := getenv("JWT_SECRET", "dev_secret_change_me")
	currency := getenv("PRICE_CURRENCY", "usd")
	cgBase := getenv("COINGECKO_BASE_URL", "https://api.coingecko.com/api/v3")
	port := getenv("PORT", "8080")

	db, err := sql.Open("postgres", dsn)
	if err != nil {
		panic(err)
	}
	defer db.Close()

	if err := db.Ping(); err != nil {
		panic(err)
	}

	app := &App{
		db:        db,
		jwtSecret: []byte(secret),
		currency:  strings.ToLower(currency),
		cgBaseURL: cgBase,
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
		coinCache: CoinCache{Items: map[string]CoinInfo{}},
	}

	if err := app.initSchema(); err != nil {
		panic(err)
	}

	if err := app.loadCoinListIntoCache(); err != nil {
		fmt.Println("warn: cannot preload coins list:", err)
	}
	app.startPriceUpdater()

	http.HandleFunc("/auth/register", app.handleRegister)
	http.HandleFunc("/auth/login", app.handleLogin)

	http.HandleFunc("/crypto", app.authMiddleware(app.handleCryptoListOrCreate))
	http.HandleFunc("/crypto/", app.authMiddleware(app.handleCryptoSubroutes))

	fmt.Println("Server listening on :" + port)
	if err := http.ListenAndServe(":"+port, nil); err != nil {
		panic(err)
	}
}

func (a *App) initSchema() error {
	schema := `
CREATE TABLE IF NOT EXISTS users (
	id SERIAL PRIMARY KEY,
	username TEXT NOT NULL UNIQUE,
	password_hash TEXT NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS cryptos (
	id SERIAL PRIMARY KEY,
	symbol TEXT NOT NULL UNIQUE,         -- BTC
	coingecko_id TEXT NOT NULL,          -- bitcoin
	name TEXT NOT NULL,                  -- Bitcoin
	last_price DOUBLE PRECISION,
	last_updated TIMESTAMPTZ,
	created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS prices (
	id BIGSERIAL PRIMARY KEY,
	crypto_id INTEGER NOT NULL REFERENCES cryptos(id) ON DELETE CASCADE,
	price DOUBLE PRECISION NOT NULL,
	created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_prices_crypto_created ON prices(crypto_id, created_at DESC);
`
	_, err := a.db.Exec(schema)
	return err
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	writeJSON(w, status, map[string]string{"error": msg})
}

func getenv(k, def string) string {
	v := os.Getenv(k)
	if v == "" {
		return def
	}
	return v
}

type Claims struct {
	UserID   int    `json:"user_id"`
	Username string `json:"username"`
	jwt.RegisteredClaims
}

func (a *App) createToken(userID int, username string) (string, error) {
	claims := &Claims{
		UserID:   userID,
		Username: username,
		RegisteredClaims: jwt.RegisteredClaims{
			ExpiresAt: jwt.NewNumericDate(time.Now().Add(24 * time.Hour)),
			IssuedAt:  jwt.NewNumericDate(time.Now()),
		},
	}
	token := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	return token.SignedString(a.jwtSecret)
}

func (a *App) parseToken(tokenStr string) (*Claims, error) {
	t, err := jwt.ParseWithClaims(tokenStr, &Claims{}, func(token *jwt.Token) (any, error) {
		return a.jwtSecret, nil
	})
	if err != nil {
		return nil, err
	}
	if claims, ok := t.Claims.(*Claims); ok && t.Valid {
		return claims, nil
	}
	return nil, errors.New("invalid token")
}

func (a *App) authMiddleware(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		if h == "" || !strings.HasPrefix(strings.ToLower(h), "bearer ") {
			writeError(w, http.StatusUnauthorized, "missing bearer token")
			return
		}
		tokenStr := strings.TrimSpace(h[len("Bearer "):])
		claims, err := a.parseToken(tokenStr)
		if err != nil {
			writeError(w, http.StatusUnauthorized, "invalid token")
			return
		}
		ctx := context.WithValue(r.Context(), "user_id", claims.UserID)
		ctx = context.WithValue(ctx, "username", claims.Username)
		next(w, r.WithContext(ctx))
	}
}

type registerReq struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

func (a *App) handleRegister(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req registerReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	req.Username = strings.TrimSpace(req.Username)
	if req.Username == "" || req.Password == "" {
		writeError(w, http.StatusBadRequest, "username and password are required")
		return
	}

	hash, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "bcrypt error")
		return
	}

	var userID int
	err = a.db.QueryRow(
		"INSERT INTO users(username, password_hash) VALUES($1,$2) RETURNING id",
		req.Username, string(hash),
	).Scan(&userID)
	if err != nil {
		if strings.Contains(err.Error(), "unique") {
			writeError(w, http.StatusConflict, "username already exists")
			return
		}
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}

	token, err := a.createToken(userID, req.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token error")
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"token": token})
}

func (a *App) handleLogin(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	var req registerReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}

	var userID int
	var hash string
	err := a.db.QueryRow("SELECT id, password_hash FROM users WHERE username=$1", req.Username).Scan(&userID, &hash)
	if err != nil {
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	if bcrypt.CompareHashAndPassword([]byte(hash), []byte(req.Password)) != nil {
		writeError(w, http.StatusUnauthorized, "invalid username or password")
		return
	}

	token, err := a.createToken(userID, req.Username)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "token error")
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"token": token})
}

func (a *App) handleCryptoListOrCreate(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		a.handleCryptoList(w, r)
	case http.MethodPost:
		a.handleCryptoCreate(w, r)
	default:
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
	}
}

type cryptoRow struct {
	ID          int
	Symbol      string
	CoinGeckoID string
	Name        string
	LastPrice   sql.NullFloat64
	LastUpdated sql.NullTime
}

type cryptoDTO struct {
	Symbol       string    `json:"symbol"`
	Name         string    `json:"name"`
	CurrentPrice float64   `json:"current_price"`
	LastUpdated  time.Time `json:"last_updated"`
}

func (a *App) handleCryptoList(w http.ResponseWriter, r *http.Request) {
	rows, err := a.db.Query("SELECT id, symbol, coingecko_id, name, last_price, last_updated FROM cryptos ORDER BY symbol ASC")
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}
	defer rows.Close()

	var list []cryptoDTO
	for rows.Next() {
		var c cryptoRow
		if err := rows.Scan(&c.ID, &c.Symbol, &c.CoinGeckoID, &c.Name, &c.LastPrice, &c.LastUpdated); err != nil {
			writeError(w, http.StatusInternalServerError, "db scan error")
			return
		}
		dto := cryptoDTO{
			Symbol: c.Symbol,
			Name:   c.Name,
		}
		if c.LastPrice.Valid {
			dto.CurrentPrice = c.LastPrice.Float64
		}
		if c.LastUpdated.Valid {
			dto.LastUpdated = c.LastUpdated.Time
		}
		list = append(list, dto)
	}

	writeJSON(w, http.StatusOK, map[string]any{"cryptos": list})
}

type createCryptoReq struct {
	Symbol string `json:"symbol"`
}

func (a *App) handleCryptoCreate(w http.ResponseWriter, r *http.Request) {
	var req createCryptoReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid json")
		return
	}
	sym := strings.ToUpper(strings.TrimSpace(req.Symbol))
	if sym == "" {
		writeError(w, http.StatusBadRequest, "symbol is required")
		return
	}
	var exists int
	err := a.db.QueryRow("SELECT 1 FROM cryptos WHERE symbol=$1", sym).Scan(&exists)
	if err == nil {
		writeError(w, http.StatusConflict, "crypto already tracked")
		return
	}
	coin, err := a.findCoinBySymbol(sym)
	if err != nil {
		writeError(w, http.StatusBadRequest, "unknown symbol (cannot map to CoinGecko id)")
		return
	}

	var cryptoID int
	err = a.db.QueryRow(
		"INSERT INTO cryptos(symbol, coingecko_id, name) VALUES($1,$2,$3) RETURNING id",
		sym, coin.ID, coin.Name,
	).Scan(&cryptoID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}

	price, err := a.fetchCurrentPrice(coin.ID)
	if err == nil {
		now := time.Now().UTC()
		_, _ = a.db.Exec("UPDATE cryptos SET last_price=$1, last_updated=$2 WHERE id=$3", price, now, cryptoID)
		_, _ = a.db.Exec("INSERT INTO prices(crypto_id, price, created_at) VALUES($1,$2,$3)", cryptoID, price, now)
		a.trimHistory(cryptoID)
	} else {
		fmt.Println("warn: cannot fetch price for", sym, err)
	}

	var c cryptoRow
	err = a.db.QueryRow("SELECT id, symbol, coingecko_id, name, last_price, last_updated FROM cryptos WHERE id=$1", cryptoID).
		Scan(&c.ID, &c.Symbol, &c.CoinGeckoID, &c.Name, &c.LastPrice, &c.LastUpdated)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}
	dto := cryptoDTO{Symbol: c.Symbol, Name: c.Name}
	if c.LastPrice.Valid {
		dto.CurrentPrice = c.LastPrice.Float64
	}
	if c.LastUpdated.Valid {
		dto.LastUpdated = c.LastUpdated.Time
	}
	writeJSON(w, http.StatusCreated, map[string]any{"crypto": dto})
}

func (a *App) handleCryptoSubroutes(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/crypto/")
	parts := strings.Split(path, "/")
	if len(parts) == 0 || parts[0] == "" {
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	sym := strings.ToUpper(parts[0])

	if len(parts) == 1 {
		switch r.Method {
		case http.MethodGet:
			a.handleCryptoGet(w, r, sym)
		case http.MethodDelete:
			a.handleCryptoDelete(w, r, sym)
		default:
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		}
		return
	}

	switch parts[1] {
	case "refresh":
		if r.Method != http.MethodPut {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		a.handleCryptoRefresh(w, r, sym)
	case "history":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		a.handleCryptoHistory(w, r, sym)
	case "stats":
		if r.Method != http.MethodGet {
			writeError(w, http.StatusMethodNotAllowed, "method not allowed")
			return
		}
		a.handleCryptoStats(w, r, sym)
	default:
		writeError(w, http.StatusNotFound, "not found")
	}
}

func (a *App) handleCryptoGet(w http.ResponseWriter, r *http.Request, sym string) {
	var c cryptoRow
	err := a.db.QueryRow("SELECT id, symbol, coingecko_id, name, last_price, last_updated FROM cryptos WHERE symbol=$1", sym).
		Scan(&c.ID, &c.Symbol, &c.CoinGeckoID, &c.Name, &c.LastPrice, &c.LastUpdated)
	if err != nil {
		writeError(w, http.StatusNotFound, "crypto not found")
		return
	}
	dto := cryptoDTO{Symbol: c.Symbol, Name: c.Name}
	if c.LastPrice.Valid {
		dto.CurrentPrice = c.LastPrice.Float64
	}
	if c.LastUpdated.Valid {
		dto.LastUpdated = c.LastUpdated.Time
	}
	writeJSON(w, http.StatusOK, dto)
}

func (a *App) handleCryptoDelete(w http.ResponseWriter, r *http.Request, sym string) {
	res, err := a.db.Exec("DELETE FROM cryptos WHERE symbol=$1", sym)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}
	aff, _ := res.RowsAffected()
	if aff == 0 {
		writeError(w, http.StatusNotFound, "crypto not found")
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{})
}

func (a *App) handleCryptoRefresh(w http.ResponseWriter, r *http.Request, sym string) {
	var id int
	var cgID, name string
	err := a.db.QueryRow("SELECT id, coingecko_id, name FROM cryptos WHERE symbol=$1", sym).Scan(&id, &cgID, &name)
	if err != nil {
		writeError(w, http.StatusNotFound, "crypto not found")
		return
	}

	price, err := a.fetchCurrentPrice(cgID)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "cannot fetch price")
		return
	}
	now := time.Now().UTC()
	_, _ = a.db.Exec("UPDATE cryptos SET last_price=$1, last_updated=$2 WHERE id=$3", price, now, id)
	_, _ = a.db.Exec("INSERT INTO prices(crypto_id, price, created_at) VALUES($1,$2,$3)", id, price, now)
	a.trimHistory(id)

	dto := cryptoDTO{
		Symbol:       sym,
		Name:         name,
		CurrentPrice: price,
		LastUpdated:  now,
	}
	writeJSON(w, http.StatusOK, map[string]any{"crypto": dto})
}

type historyPoint struct {
	Price     float64   `json:"price"`
	Timestamp time.Time `json:"timestamp"`
}

func (a *App) handleCryptoHistory(w http.ResponseWriter, r *http.Request, sym string) {
	var id int
	err := a.db.QueryRow("SELECT id FROM cryptos WHERE symbol=$1", sym).Scan(&id)
	if err != nil {
		writeError(w, http.StatusNotFound, "crypto not found")
		return
	}
	rows, err := a.db.Query("SELECT price, created_at FROM prices WHERE crypto_id=$1 ORDER BY created_at DESC LIMIT 100", id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}
	defer rows.Close()

	var hist []historyPoint
	for rows.Next() {
		var p historyPoint
		if err := rows.Scan(&p.Price, &p.Timestamp); err != nil {
			writeError(w, http.StatusInternalServerError, "db scan error")
			return
		}
		hist = append(hist, p)
	}
	writeJSON(w, http.StatusOK, map[string]any{"symbol": sym, "history": hist})
}

func (a *App) handleCryptoStats(w http.ResponseWriter, r *http.Request, sym string) {
	var id int
	var lastPrice sql.NullFloat64
	err := a.db.QueryRow("SELECT id, last_price FROM cryptos WHERE symbol=$1", sym).Scan(&id, &lastPrice)
	if err != nil {
		writeError(w, http.StatusNotFound, "crypto not found")
		return
	}
	rows, err := a.db.Query("SELECT price, created_at FROM prices WHERE crypto_id=$1 ORDER BY created_at ASC", id)
	if err != nil {
		writeError(w, http.StatusInternalServerError, "db error")
		return
	}
	defer rows.Close()

	var prices []float64
	for rows.Next() {
		var p float64
		var t time.Time
		if err := rows.Scan(&p, &t); err != nil {
			writeError(w, http.StatusInternalServerError, "db scan error")
			return
		}
		prices = append(prices, p)
	}

	stats := map[string]any{
		"min_price":           0.0,
		"max_price":           0.0,
		"avg_price":           0.0,
		"price_change":        0.0,
		"price_change_percent": 0.0,
		"records_count":       len(prices),
	}
	if len(prices) > 0 {
		min, max, sum := prices[0], prices[0], 0.0
		for _, v := range prices {
			if v < min {
				min = v
			}
			if v > max {
				max = v
			}
			sum += v
		}
		stats["min_price"] = min
		stats["max_price"] = max
		stats["avg_price"] = sum / float64(len(prices))
		first := prices[0]
		last := prices[len(prices)-1]
		change := last - first
		stats["price_change"] = change
		if first != 0 {
			stats["price_change_percent"] = (change / first) * 100.0
		}
	}

	cur := 0.0
	if lastPrice.Valid {
		cur = lastPrice.Float64
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"symbol":        sym,
		"current_price": cur,
		"stats":         stats,
	})
}

func (a *App) loadCoinListIntoCache() error {
	req, _ := http.NewRequest("GET", a.cgBaseURL+"/coins/list", nil)
	req.Header.Set("User-Agent", "cryptoapi/0.1 (+demo)")
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("coingecko /coins/list status %d: %s", resp.StatusCode, string(b))
	}
	var list []CoinInfo
	if err := json.NewDecoder(resp.Body).Decode(&list); err != nil {
		return err
	}
	m := map[string]CoinInfo{}
	for _, c := range list {
		key := strings.ToLower(c.Symbol) // символ может повторяться, мы берем первый попавшийся
		if _, exists := m[key]; !exists {
			m[key] = c
		}
	}
	a.coinCache.Items = m
	a.coinCache.LastLoaded = time.Now()
	return nil
}

func (a *App) findCoinBySymbol(symbolUpper string) (CoinInfo, error) {
	symLower := strings.ToLower(symbolUpper)
	if time.Since(a.coinCache.LastLoaded) > 6*time.Hour || len(a.coinCache.Items) == 0 {
		_ = a.loadCoinListIntoCache()
	}
	if c, ok := a.coinCache.Items[symLower]; ok {
		return c, nil
	}
	type searchResp struct {
		Coins []CoinInfo `json:"coins"`
	}
	req, _ := http.NewRequest("GET", a.cgBaseURL+"/search?query="+symbolUpper, nil)
	req.Header.Set("User-Agent", "cryptoapi/0.1 (+demo)")
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return CoinInfo{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return CoinInfo{}, fmt.Errorf("search status %d", resp.StatusCode)
	}
	var sr searchResp
	if err := json.NewDecoder(resp.Body).Decode(&sr); err != nil {
		return CoinInfo{}, err
	}
	for _, c := range sr.Coins {
		if strings.EqualFold(c.Symbol, symbolUpper) {
			return c, nil
		}
	}
	return CoinInfo{}, errors.New("symbol not found in coingecko")
}

func (a *App) fetchCurrentPrice(coingeckoID string) (float64, error) {
	url := a.cgBaseURL + "/simple/price?ids=" + coingeckoID + "&vs_currencies=" + a.currency
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "cryptoapi/0.1 (+demo)")
	resp, err := a.httpClient.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		b, _ := io.ReadAll(resp.Body)
		return 0, fmt.Errorf("price status %d: %s", resp.StatusCode, string(b))
	}
	var data map[string]map[string]float64
	if err := json.NewDecoder(resp.Body).Decode(&data); err != nil {
		return 0, err
	}
	if m, ok := data[coingeckoID]; ok {
		if v, ok2 := m[a.currency]; ok2 {
			return v, nil
		}
	}
	return 0, errors.New("price not found in response")
}

func (a *App) startPriceUpdater() {
	go func() {
		ticker := time.NewTicker(30 * time.Second)
		defer ticker.Stop()
		for {
			<-ticker.C
			if err := a.updateAllPricesOnce(); err != nil {
				fmt.Println("updateAllPrices error:", err)
			}
		}
	}()
}

func (a *App) updateAllPricesOnce() error {
	rows, err := a.db.Query("SELECT id, coingecko_id FROM cryptos")
	if err != nil {
		return err
	}
	defer rows.Close()

	type pair struct {
		id   int
		cgID string
	}
	var all []pair
	for rows.Next() {
		var p pair
		if err := rows.Scan(&p.id, &p.cgID); err != nil {
			return err
		}
		all = append(all, p)
	}

	for _, p := range all {
		price, err := a.fetchCurrentPrice(p.cgID)
		if err != nil {
			fmt.Println("warn: price fetch failed for", p.cgID, err)
			continue
		}
		now := time.Now().UTC()
		_, _ = a.db.Exec("UPDATE cryptos SET last_price=$1, last_updated=$2 WHERE id=$3", price, now, p.id)
		_, _ = a.db.Exec("INSERT INTO prices(crypto_id, price, created_at) VALUES($1,$2,$3)", p.id, price, now)
		a.trimHistory(p.id)
	}
	return nil
}

// Сохраняем только 100 последних записей истории
func (a *App) trimHistory(cryptoID int) {
	_, _ = a.db.Exec(`
	DELETE FROM prices
	WHERE crypto_id = $1
	AND id NOT IN (
	SELECT id FROM prices WHERE crypto_id=$1 ORDER BY created_at DESC LIMIT 100
	)`, cryptoID)
}

// ======== МЕЛОЧИ ========

// parseInt helper (не обязателен, но полезен)
func parseInt(s string) (int, error) {
	return strconv.Atoi(s)
}
