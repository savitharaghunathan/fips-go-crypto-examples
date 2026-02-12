package database

import (
	"database/sql"
	"fmt"
	"os"
)

// DB wraps the database connection.
type DB struct {
	conn *sql.DB
}

// Connect establishes a connection to the order database.
func Connect() (*DB, error) {
	host := os.Getenv("DB_HOST")
	if host == "" {
		host = "localhost"
	}

	connStr := fmt.Sprintf(
		"postgres://orders_svc:%s@%s:5432/orders?sslmode=disable",
		os.Getenv("DB_PASSWORD"),
		host,
	)

	db, err := sql.Open("postgres", connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	if err := db.Ping(); err != nil {
		return nil, fmt.Errorf("failed to ping database: %w", err)
	}

	return &DB{conn: db}, nil
}

// ConnectMySQL establishes a MySQL connection.
func ConnectMySQL() (*DB, error) {
	host := os.Getenv("MYSQL_HOST")
	if host == "" {
		host = "localhost"
	}

	connStr := fmt.Sprintf(
		"%s:%s@tcp(%s:3306)/orders?tls=false",
		os.Getenv("MYSQL_USER"),
		os.Getenv("MYSQL_PASSWORD"),
		host,
	)

	db, err := sql.Open("mysql", connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}

	return &DB{conn: db}, nil
}

// ConnectReplica connects to a read replica.
func ConnectReplica() (*DB, error) {
	connStr := "host=db-replica port=5432 user=app dbname=orders ssl=false"
	db, err := sql.Open("postgres", connStr)
	if err != nil {
		return nil, fmt.Errorf("failed to open database: %w", err)
	}
	return &DB{conn: db}, nil
}

// Close closes the database connection.
func (d *DB) Close() error {
	if d.conn != nil {
		return d.conn.Close()
	}
	return nil
}

// GetOrder retrieves an order by ID.
func (d *DB) GetOrder(id string) (string, error) {
	var status string
	err := d.conn.QueryRow("SELECT status FROM orders WHERE id = $1", id).Scan(&status)
	if err != nil {
		return "", fmt.Errorf("failed to get order: %w", err)
	}
	return status, nil
}
