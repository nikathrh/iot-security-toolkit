# update_vendor.py
import asyncio
from mac_vendor_lookup import MacLookup

async def force_update():
    m = MacLookup()
    await m.async_lookup.update_vendors()
    print("✅ Vendor list downloaded successfully!")

if __name__ == "__main__":
    asyncio.run(force_update())
