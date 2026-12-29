"""Signs a file .sif as Apptainer does: sif-sign.py FILE pgp|dsse KEY. For the tests, without having Apptainer."""
import base64, hashlib, json, os, struct, subprocess, sys, tempfile

path, how, key = sys.argv[1:4]
with open(path, "r+b") as file:
    data = bytearray(file.read())
    places, = struct.unpack_from("<q", data, 88)
    first, = struct.unpack_from("<q", data, 96)
    at = [first + 585 * i for i in range(places)]
    parts = [(p, *struct.unpack_from("<i?IIIqq", data, p)) for p in at if data[p + 4]]
    group = next(p[4] for p in parts if p[1] == 0x4004)
    ours = [p for p in parts if p[4] == group]
    least = min(p[3] for p in ours)
    sha = lambda text: "sha256:" + hashlib.sha256(text).hexdigest()
    objects = []
    for p, kind, _, number, _, linked, start, size in ours:
        told = struct.pack("<i?II", kind, True, number - least, linked) + data[p + 25:p + 33] + data[p + 41:p + 49] + data[p + 57:p + 585]
        objects.append({"relativeId": number - least, "descriptorDigest": sha(told), "objectDigest": sha(data[start:start + size])})
    seen = {"version": 1, "header": {"digest": sha(data[:45] + data[48:64])}, "objects": objects}
    text = json.dumps(seen).encode() + b"\n"
    if how == "pgp":
        signature = subprocess.run(["gpg", "--batch", "--yes", "--clear-sign", "-u", key], input=text, stdout=subprocess.PIPE, check=True).stdout
    else:
        media = "application/vnd.sylabs.sif-metadata+json"
        whole = f"DSSEv1 {len(media)} {media} {len(text)} ".encode() + text
        with tempfile.TemporaryDirectory() as folder:
            name = os.path.join(folder, "text")
            with open(name, "wb") as out:
                out.write(whole)
            made = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key, name], stdout=subprocess.PIPE, check=True).stdout
        code = lambda b: base64.b64encode(b).decode()
        signature = json.dumps({"payloadType": media, "payload": code(text), "signatures": [{"sig": code(made)}]}).encode()
    free = next(p for p in at if not data[p + 4])
    start = len(data)
    number = max(p[3] for p in parts) + 1
    part = struct.pack("<i?IIIqqqqqqq", 0x4005, True, number, 0, group, start, len(signature), len(signature), 0, 0, 0, 0)
    data[free:free + 585] = part + b"signature".ljust(128, b"\0") + struct.pack("<i", 5).ljust(384, b"\0")
    file.seek(0)
    file.write(data + signature)
