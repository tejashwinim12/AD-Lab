from pydantic import BaseModel


class AssetBase(BaseModel):
    hostname: str
    operating_system: str | None = None
    platform: str | None = None
    distribution: str | None = None
    architecture: str | None = None
    ip_address: str | None = None
    status: str = "Active"
    last_seen: str | None = None
    firewall_status: str = "Unknown"
    security_score: int = 100


class AssetCreate(AssetBase):
    pass


class AssetResponse(AssetBase):
    id: int

    class Config:
        from_attributes = True