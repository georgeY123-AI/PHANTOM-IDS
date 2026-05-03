import os
from motor.motor_asyncio import AsyncIOMotorClient
from dotenv import load_dotenv

load_dotenv()

# Read the SAME env vars as the .NET Worker and the Flask dashboard
MONGO_URI = os.getenv("MONGODB_CONNECTION_STRING", "")
MONGO_DB  = os.getenv("MONGODB_DATABASE_NAME", "IDSN")

client: AsyncIOMotorClient = None
db = None


async def connect_db():
    global client, db
    if not MONGO_URI:
        raise RuntimeError("MONGODB_CONNECTION_STRING not set in .env")
    client = AsyncIOMotorClient(MONGO_URI)
    db = client[MONGO_DB]
    print(f"Connected to MongoDB: {MONGO_DB}")


async def close_db():
    global client
    if client:
        client.close()


def get_alerts_collection():
    return db["phantom_alerts"]


def get_rules_collection():
    return db["Rules"]


