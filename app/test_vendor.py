from mac_vendor_lookup import MacLookup, VendorNotFoundError

try:
    vendor = MacLookup().lookup("C8:94:02:00:00:00")
    print("✅ Vendor:", vendor)
except VendorNotFoundError:
    print("⚠️ Vendor not found in database (but lookup is working)")
except Exception as e:
    print("❌ Error:", e)
