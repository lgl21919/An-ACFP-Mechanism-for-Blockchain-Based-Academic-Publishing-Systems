package db

import (
    "database/sql"
    //"fmt"
    "log"
    "sync"
    
    _ "github.com/mattn/go-sqlite3"
)

var (
    instance *sql.DB
    once     sync.Once
)

// InitDB initializes the database connection and table schema
func InitDB(dbPath string) (*sql.DB, error) {
    var err error
    
    once.Do(func() {
        instance, err = sql.Open("sqlite3", dbPath)
        if err != nil {
            log.Printf("Database connection failed: %v", err)
            return
        }
        
        // Create users table (if not exists)
        _, err = instance.Exec(`
        CREATE TABLE IF NOT EXISTS users (
            username TEXT,
            off_chain_id TEXT,
            on_chain_identity TEXT,
            pseudonym_base TEXT,
            phase_pseudonym TEXT,
            role TEXT,
            phase TEXT DEFAULT 'SUBMISSION',
            review_mode TEXT,
            attributes TEXT,
            PRIMARY KEY (off_chain_id, phase, review_mode)
        )`)
        
        if err != nil {
            log.Printf("Failed to create users table: %v", err)
            return
        }
        
        // If the table already exists, try adding new columns (compatible with old DBs; ignore errors)
        instance.Exec("ALTER TABLE users ADD COLUMN phase_pseudonym TEXT")
        instance.Exec("ALTER TABLE users ADD COLUMN review_mode TEXT")
        
        // Create papers table
        _, err = instance.Exec(`
        CREATE TABLE IF NOT EXISTS papers (
            paper_id TEXT PRIMARY KEY,
            title TEXT,
            abstract TEXT,
            content_hash TEXT,
            author_identity TEXT,
            status TEXT,
            phase TEXT,
            metadata TEXT,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        )`)
        
        if err != nil {
            log.Printf("Failed to create papers table: %v", err)
            return
        }
    })
    
    return instance, err
}

// GetDB returns the database connection instance
func GetDB() (*sql.DB, error) {
    if instance == nil {
        return InitDB("./academic_publishing.db")
    }
    return instance, nil
}

// CloseDB closes the database connection
func CloseDB() {
    if instance != nil {
        instance.Close()
        instance = nil
    }
}
