"""Import normalized JSON exported by the Windows PowerShell collector."""
import argparse
import json
import urllib.request

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("json_file")
    parser.add_argument("--api", default="http://127.0.0.1:8000/api/v1/events")
    parser.add_argument("--api-key", default="change-this-local-lab-key")
    args = parser.parse_args()

    with open(args.json_file, "r", encoding="utf-8-sig") as f:
        events = json.load(f)
    if isinstance(events, dict):
        events = [events]
    if not events:
        print("No events to import.")
        return

    # Send batches to keep requests bounded.
    accepted = 0
    for offset in range(0, len(events), 200):
        payload = json.dumps({"events": events[offset:offset + 200]}).encode()
        req = urllib.request.Request(
            args.api, data=payload, method="POST",
            headers={"Content-Type": "application/json", "X-API-Key": args.api_key}
        )
        with urllib.request.urlopen(req, timeout=20) as response:
            result = json.loads(response.read().decode())
            accepted += result.get("accepted", 0)
    print(f"Imported {accepted} events.")

if __name__ == "__main__":
    main()
