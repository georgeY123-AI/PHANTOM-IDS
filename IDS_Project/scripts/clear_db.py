#!/usr/bin/env python3
"""
clear_db.py — Clears the phantom_alerts collection from MongoDB on startup.
Run this before starting the IDS pipeline to get a clean session.

Usage:
    python3 clear_db.py
    python3 clear_db.py --collection phantom_alerts   (default)
    python3 clear_db.py --all                         (clears all IDS collections)
"""

import os
import sys
import argparse
from dotenv import load_dotenv

# Load from signature_engine (dashboard/.env is a symlink to it)
for _env_path in [
    '/home/kali/IDS_Project/signature_engine/.env',
    '/home/kali/IDS_Project/dashboard/.env',
    '/home/kali/IDS_Project/.env',
]:
    load_dotenv(_env_path)

# Support all key name variants used across the project
MONGODB_URI = (
    os.environ.get('MONGODB_CONNECTION_STRING') or
    os.environ.get('MONGO_ATLAS_URL') or
    os.environ.get('MONGODB_URI') or
    os.environ.get('MONGO_URL') or
    ''
)
DB_NAME = (
    os.environ.get('MONGODB_DATABASE_NAME') or
    os.environ.get('MONGO_DB_NAME') or
    'IDSN'
)

IDS_COLLECTIONS = ['phantom_alerts', 'Rules', 'SyncMetadata']

def clear_collection(db, name):
    if name not in db.list_collection_names():
        print(f"  [{name}] collection does not exist — skipping")
        return 0
    result = db[name].delete_many({})
    print(f"  [{name}] cleared {result.deleted_count} documents")
    return result.deleted_count

def main():
    parser = argparse.ArgumentParser(description="Clear PHANTOM IDS MongoDB collections")
    parser.add_argument('--collection', default='phantom_alerts',
                        help='Collection to clear (default: phantom_alerts)')
    parser.add_argument('--all', action='store_true',
                        help='Clear all IDS collections (phantom_alerts, Rules, SyncMetadata)')
    args = parser.parse_args()

    if not MONGODB_URI:
        print("[!] MONGODB_URI not set in .env — cannot connect")
        sys.exit(1)

    try:
        from pymongo import MongoClient
        client = MongoClient(MONGODB_URI, serverSelectionTimeoutMS=5000)
        client.server_info()  # triggers connection
        db = client[DB_NAME]
        print(f"[*] Connected to MongoDB — database: {DB_NAME}")
    except Exception as e:
        print(f"[!] MongoDB connection failed: {e}")
        print("    Skipping DB clear — pipeline will still start")
        sys.exit(0)   # non-fatal: IDS can run without DB

    total = 0
    if args.all:
        print("[*] Clearing all IDS collections:")
        for col in IDS_COLLECTIONS:
            total += clear_collection(db, col)
    else:
        print(f"[*] Clearing collection: {args.collection}")
        total += clear_collection(db, args.collection)

    print(f"[✓] Done — {total} total documents removed")
    client.close()

if __name__ == '__main__':
    main()



