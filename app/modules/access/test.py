from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3]))

from app.db.conexion import get_supabase_admin


def main() -> None:
    client = get_supabase_admin()
    response = client.rpc("get_access_requests").execute()
    print(response.data)
    if response.data is not None:
        print("OI WAA")
    else:
        print("error")  


if __name__ == "__main__":
    main()


