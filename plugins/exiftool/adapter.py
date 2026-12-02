"""
Adapter for ExifTool (exiftool / exifread / pillow).
Extracts passive image metadata, camera specifications, timestamps, and GPS coordinates.
Supports local files, uploaded files, and remote image URLs.
"""

import json
import sys
from typing import Any


class Adapter:
    def build_command(self, user_input: str) -> list[str]:
        target = user_input.strip()
        script = r'''
import sys, json, os, urllib.request, tempfile
from pathlib import Path
import exifread
from PIL import Image, ExifTags

target = sys.argv[1].strip()
print(f"[*] Starting ExifTool metadata analysis for target: '{target}'")

temp_file = None
file_path = target

# Check if target is a web URL
if target.startswith("http://") or target.startswith("https://"):
    try:
        print(f"[*] Downloading remote image from: {target}...")
        req = urllib.request.Request(
            target,
            headers={"User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36"}
        )
        tmp = tempfile.NamedTemporaryFile(delete=False, suffix=".jpg")
        with urllib.request.urlopen(req, timeout=15) as response, open(tmp.name, "wb") as out_file:
            out_file.write(response.read())
        file_path = tmp.name
        temp_file = tmp.name
        print("[+] Downloaded successfully.")
    except Exception as e:
        print(f"[!] Could not download target image: {e}", file=sys.stderr)
        sys.exit(1)

# Check local file paths and common directories
if not os.path.exists(file_path):
    candidates = [
        os.path.join("uploads", os.path.basename(target)),
        os.path.join("app", "static", "samples", os.path.basename(target)),
        os.path.join("uploads", target),
    ]
    for c in candidates:
        if os.path.exists(c):
            file_path = c
            break

if not os.path.exists(file_path):
    print(f"[!] File not found: '{target}'. Please provide a valid file path, uploaded image, or image URL.", file=sys.stderr)
    sys.exit(1)

results = {}
try:
    file_size_kb = round(os.path.getsize(file_path) / 1024, 2)
    results["File Size"] = f"{file_size_kb} KB"
    results["File Name"] = os.path.basename(target)
except Exception:
    pass

# Helper to convert DMS (degrees, minutes, seconds) to decimal degrees
def _to_float(v):
    if hasattr(v, "num") and hasattr(v, "den"):
        return float(v.num) / float(v.den) if v.den != 0 else 0.0
    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, tuple) and len(v) == 2:
        return float(v[0]) / float(v[1]) if v[1] != 0 else 0.0
    try:
        return float(v)
    except Exception:
        return 0.0

def parse_dms(dms_values):
    if dms_values is None:
        return None
    try:
        if hasattr(dms_values, "values"):
            vals = dms_values.values
        else:
            vals = list(dms_values)
        if len(vals) >= 3:
            deg = _to_float(vals[0])
            minute = _to_float(vals[1])
            sec = _to_float(vals[2])
            return deg + (minute / 60.0) + (sec / 3600.0)
        elif len(vals) == 1:
            return _to_float(vals[0])
    except Exception:
        pass
    return None

lat = None
lon = None
alt = None

# Read dimensions & EXIF with Pillow
try:
    with Image.open(file_path) as img:
        results["Image Format"] = img.format or "Unknown"
        results["Dimensions"] = f"{img.width} x {img.height} px"
        results["Color Mode"] = img.mode

        exif = img.getexif()
        if exif:
            gps_ifd = exif.get_ifd(ExifTags.IFD.GPSInfo)
            if gps_ifd:
                p_lat = parse_dms(gps_ifd.get(ExifTags.GPS.GPSLatitude))
                p_lat_ref = gps_ifd.get(ExifTags.GPS.GPSLatitudeRef)
                p_lon = parse_dms(gps_ifd.get(ExifTags.GPS.GPSLongitude))
                p_lon_ref = gps_ifd.get(ExifTags.GPS.GPSLongitudeRef)
                p_alt = _to_float(gps_ifd.get(ExifTags.GPS.GPSAltitude))

                if p_lat is not None and p_lon is not None:
                    if p_lat_ref and str(p_lat_ref).upper().startswith("S"):
                        p_lat = -p_lat
                    if p_lon_ref and str(p_lon_ref).upper().startswith("W"):
                        p_lon = -p_lon
                    lat = p_lat
                    lon = p_lon
                    if p_alt:
                        alt = p_alt
except Exception as e:
    pass

# Read EXIF metadata with ExifRead
try:
    with open(file_path, "rb") as f:
        tags = exifread.process_file(f, details=True)
        tag_mapping = {
            "Image Make": "Camera Make",
            "Image Model": "Camera Model",
            "Image Software": "Software / Editor",
            "EXIF DateTimeOriginal": "Original Date/Time",
            "EXIF DateTimeDigitized": "Digitized Date/Time",
            "Image DateTime": "File Modify Date/Time",
            "EXIF LensModel": "Lens Model",
            "EXIF ExposureTime": "Exposure Time",
            "EXIF FNumber": "F-Number",
            "EXIF ISOSpeedRatings": "ISO Speed",
            "EXIF FocalLength": "Focal Length",
        }
        for tag_k, label in tag_mapping.items():
            if tag_k in tags:
                results[label] = str(tags[tag_k]).strip()

        # If GPS wasn't already found via Pillow, check ExifRead GPS tags
        if lat is None or lon is None:
            lat_tag = tags.get("GPS GPSLatitude")
            lat_ref = tags.get("GPS GPSLatitudeRef")
            lon_tag = tags.get("GPS GPSLongitude")
            lon_ref = tags.get("GPS GPSLongitudeRef")
            alt_tag = tags.get("GPS GPSAltitude")

            if lat_tag and lon_tag:
                e_lat = parse_dms(lat_tag)
                e_lon = parse_dms(lon_tag)
                if e_lat is not None and e_lon is not None:
                    if lat_ref and str(lat_ref).strip().upper().startswith("S"):
                        e_lat = -e_lat
                    if lon_ref and str(lon_ref).strip().upper().startswith("W"):
                        e_lon = -e_lon
                    lat = e_lat
                    lon = e_lon
                    if alt_tag:
                        alt = _to_float(alt_tag)
except Exception as exc:
    print(f"[!] Warning reading EXIF tags: {exc}")

# Format GPS results
if lat is not None and lon is not None:
    results["GPS Coordinates"] = f"{lat:.6f}, {lon:.6f}"
    results["GPS Latitude"] = f"{abs(lat):.6f}° {'N' if lat >= 0 else 'S'}"
    results["GPS Longitude"] = f"{abs(lon):.6f}° {'E' if lon >= 0 else 'W'}"
    if alt is not None and alt > 0:
        results["GPS Altitude"] = f"{alt:.1f} m"
    results["GPS Map Location"] = f"https://www.google.com/maps?q={lat:.6f},{lon:.6f}"
    results["OpenStreetMap"] = f"https://www.openstreetmap.org/?mlat={lat:.6f}&mlon={lon:.6f}#map=16/{lat:.6f}/{lon:.6f}"
    print(f"[+] Discovered Geolocation: {lat:.6f}, {lon:.6f}")
    print(f"[+] Google Maps: https://www.google.com/maps?q={lat:.6f},{lon:.6f}")
else:
    results["Geolocation (GPS)"] = "Not embedded in file — No GPS metadata found (Location data was stripped or not recorded by device)"
    print("[-] Geolocation (GPS): Not embedded in file — No GPS coordinates found.")

if temp_file and os.path.exists(temp_file):
    try:
        os.remove(temp_file)
    except Exception:
        pass

for k, v in results.items():
    print(f"[+] {k}: {v}")

print("[DATA_JSON] " + json.dumps(results))
'''
        return [sys.executable, "-c", script, target]

    def parse_output(self, raw: str) -> list[dict[str, Any]]:
        findings = []
        try:
            data = None
            for line in raw.splitlines():
                if line.startswith("[DATA_JSON] "):
                    data = json.loads(line[12:].strip())
                    break

            if data:
                # Prioritize GPS items at the top of findings if present
                priority_keys = ["GPS Coordinates", "GPS Map Location", "OpenStreetMap", "GPS Latitude", "GPS Longitude", "GPS Altitude", "Geolocation (GPS)"]
                ordered_keys = [k for k in priority_keys if k in data] + [k for k in data.keys() if k not in priority_keys]

                for k in ordered_keys:
                    v = data[k]
                    is_url = str(v).startswith("http://") or str(v).startswith("https://")
                    findings.append({
                        "label": k,
                        "value": str(v),
                        "type": "url" if is_url else "text",
                        "confidence": "high"
                    })
        except Exception:
            pass

        if not findings and "file not found" in raw.lower():
            findings.append({
                "label": "Error",
                "value": "Target file or URL could not be opened. Provide a local image path, uploaded photo, or direct image URL.",
                "confidence": "high"
            })

        return findings
