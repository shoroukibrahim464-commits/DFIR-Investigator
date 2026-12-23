
import sqlite3
import os

from flask import g


# Database location
DATABASE = os.path.join("instance", "dfir.db")
#to work with any os


# ---------------------------------------
# Database Connection
# ---------------------------------------

def get_db():

    if "db" not in g:  #checks if there are already a connection else it creates one

        os.makedirs("instance", exist_ok=True) #create the instance folder if missing so connection doesnot fail

        g.db = sqlite3.connect(DATABASE)

        g.db.execute("PRAGMA foreign_keys = ON")

        g.db.row_factory = sqlite3.Row

       # g.db.execute("PRAGMA foreign_keys = ON")
        
    return g.db


# ---------------------------------------
# Close Database Connection
# ---------------------------------------

def close_db(error=None):

    db = g.pop("db", None)

    if db is not None:
        db.close()


# ---------------------------------------
# Initialize Database
# ---------------------------------------

def init_db():

    os.makedirs("instance", exist_ok=True)

    db = sqlite3.connect(DATABASE)

    # Cases table from Phase 2
    db.execute("""
        CREATE TABLE IF NOT EXISTS cases (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            case_code TEXT UNIQUE NOT NULL,

            title TEXT NOT NULL,

            description TEXT,

            priority TEXT NOT NULL,

            status TEXT NOT NULL,

            created_at TEXT NOT NULL,

            updated_at TEXT NOT NULL
        )
    """)

    # Evidence table
    db.execute("""
        CREATE TABLE IF NOT EXISTS evidence (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            case_id INTEGER NOT NULL,

            original_filename TEXT NOT NULL,

            stored_filename TEXT NOT NULL,

            file_path TEXT NOT NULL,

            file_type TEXT,

            file_size INTEGER NOT NULL,

            sha256_hash TEXT NOT NULL,

            uploaded_at TEXT NOT NULL,

            FOREIGN KEY (case_id)
                REFERENCES cases(id)
                ON DELETE CASCADE
        )
    """)

    # Chain of custody table
    db.execute("""
        CREATE TABLE IF NOT EXISTS chain_of_custody (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            evidence_id INTEGER NOT NULL,

            action TEXT NOT NULL,

            details TEXT,

            action_time TEXT NOT NULL,

            FOREIGN KEY (evidence_id)
                REFERENCES evidence(id)
                ON DELETE CASCADE
        )
    """)

    
    db.execute("""
        CREATE TABLE IF NOT EXISTS analysis_results (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            evidence_id INTEGER NOT NULL,
            analysis_json TEXT NOT NULL,
            analyzed_at TEXT NOT NULL,

            FOREIGN KEY (evidence_id)
            REFERENCES evidence(id)
            ON DELETE CASCADE
        )
    """)


    db.execute("""
        CREATE TABLE IF NOT EXISTS timeline_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            evidence_id INTEGER,
            event_time TEXT NOT NULL,
            original_timestamp TEXT,
            source_type TEXT NOT NULL,
            description TEXT,
            timezone_note TEXT,
            created_at TEXT NOT NULL,

            FOREIGN KEY (case_id)
                REFERENCES cases(id)
                ON DELETE CASCADE,

            FOREIGN KEY (evidence_id)
                REFERENCES evidence(id)
                ON DELETE SET NULL
        )
    """)

  
    db.execute("""
        CREATE TABLE IF NOT EXISTS timeline_events (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            case_id INTEGER NOT NULL,
            evidence_id INTEGER,
            event_time TEXT NOT NULL,
            original_timestamp TEXT,
            source_type TEXT NOT NULL,
            description TEXT,
            timezone_note TEXT,
            created_at TEXT NOT NULL,

            FOREIGN KEY (case_id)
                REFERENCES cases(id)
                ON DELETE CASCADE,

            FOREIGN KEY (evidence_id)
                REFERENCES evidence(id)
                ON DELETE SET NULL
        )
    """)

    # ---------------------------------------
    # Phase 5: Users Table
    # ---------------------------------------

    db.execute("""
        CREATE TABLE IF NOT EXISTS users (

            id INTEGER PRIMARY KEY AUTOINCREMENT,

            username TEXT NOT NULL UNIQUE COLLATE NOCASE,

            email TEXT NOT NULL UNIQUE COLLATE NOCASE,

            password_hash TEXT NOT NULL,

            role TEXT NOT NULL DEFAULT 'investigator'
                CHECK (role IN ('admin', 'investigator')),

            created_at TEXT NOT NULL
        )
    """)


    db.commit()
    db.close()

