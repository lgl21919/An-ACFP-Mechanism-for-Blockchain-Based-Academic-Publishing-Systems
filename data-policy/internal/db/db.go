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

// InitDB initializes the database connection and schema
func InitDB(dbPath string) (*sql.DB, error) {
    var err error
    
    once.Do(func() {
        instance, err = sql.Open("sqlite3", dbPath)
        if err != nil {
            log.Printf("database connection failed: %v", err)
            return
        }
        
        // Create users table if not exists
        _, err = instance.Exec(`
        CREATE TABLE IF NOT EXISTS users (
            username TEXT,
            off_chain_id TEXT,
            on_chain_identity TEXT,
            pseudonym_base TEXT,
            role TEXT,
            phase TEXT DEFAULT 'SUBMISSION',
            attributes TEXT,
            PRIMARY KEY (off_chain_id, phase)
        )`)
        
        if err != nil {
            log.Printf("failed to create users table: %v", err)
            return
        }
        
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
            log.Printf("failed to create papers table: %v", err)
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