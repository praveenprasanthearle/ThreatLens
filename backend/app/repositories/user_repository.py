from datetime import datetime, timezone
from typing import Optional
from bson import ObjectId
from motor.motor_asyncio import AsyncIOMotorDatabase
from app.models.user import UserModel


class UserRepository:
    def __init__(self, db: AsyncIOMotorDatabase):
        self.collection = db.users

    async def get_by_email(self, email: str) -> Optional[UserModel]:
        doc = await self.collection.find_one({"email": email.lower().strip()})
        if doc:
            doc["_id"] = str(doc["_id"])
            return UserModel(**doc)
        return None

    async def get_by_id(self, user_id: str) -> Optional[UserModel]:
        try:
            query = {"_id": ObjectId(user_id)} if ObjectId.is_valid(user_id) else {"_id": user_id}
        except Exception:
            query = {"_id": user_id}
        
        doc = await self.collection.find_one(query)
        if doc:
            doc["_id"] = str(doc["_id"])
            return UserModel(**doc)
        return None

    async def create(self, user_in: UserModel) -> UserModel:
        user_dict = user_in.model_dump(by_alias=True, exclude_none=True)
        user_dict["email"] = user_dict["email"].lower().strip()
        if "_id" in user_dict and user_dict["_id"] is None:
            del user_dict["_id"]
        
        result = await self.collection.insert_one(user_dict)
        user_in.id = str(result.inserted_id)
        return user_in

    async def update_last_login(self, user_id: str):
        try:
            query = {"_id": ObjectId(user_id)} if ObjectId.is_valid(user_id) else {"_id": user_id}
        except Exception:
            query = {"_id": user_id}
        await self.collection.update_one(
            query,
            {"$set": {"last_login": datetime.now(timezone.utc)}}
        )
