"""Download the public Loghub OpenSSH sample and check it is the expected file."""
import hashlib
from pathlib import Path
from urllib.request import urlopen

URL = "https://raw.githubusercontent.com/logpai/loghub/master/OpenSSH/OpenSSH_2k.log"
SHA256 = "1e4912727fa88245113d41b16a0cd25ceadba7f931e1c406542885b91254264f"

data = urlopen(URL, timeout=30).read()
if hashlib.sha256(data).hexdigest() != SHA256:
    raise SystemExit("The file has changed since this investigation. Not saved.")
target = Path(__file__).parent / "data" / "OpenSSH_2k.log"
target.parent.mkdir(exist_ok=True)
target.write_bytes(data)
print(f"Saved {target}")
