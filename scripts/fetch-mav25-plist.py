#!/usr/bin/env python3
"""Fetch the Mav25 baseband Info/Options plists from the official Apple IPSW.

ABM/BBUpdater only need Baseband/Mav25/{Info,Options}.plist (~1.1 KiB; the
Options.plist shipped in the .bbfw is empty) bind-mounted over
/usr/standalone/firmware; Fake Boot never downloads Sahara firmware, so the
rest of the 137 MiB Mav25 .bbfw is discarded while streaming. The plists are
Apple binaries and are never committed: this script range-reads the IPSW zip
directory and BuildManifest.plist from the profile's official Apple CDN URL,
streams the BasebandFirmware member, and extracts just the two plists,
validating CRC, plist identity and pinned sha256. No secret is required.

Usage: fetch-mav25-plist.py <output-standalone-dir> [--os <profile>]
Writes <output-standalone-dir>/Baseband/Mav25/{Info,Options}.plist, ready for
build-fuxi-gpu-addon.py --baseband --baseband-dir <output-standalone-dir>.
"""
import argparse, hashlib, io, pathlib, plistlib, struct, sys, tomllib, urllib.request, zipfile, zlib

# Pins for ios-27.0.1-24A446-v57ap (Mav25-2.10.04.Release.bbfw). A profile bump
# that changes the baseband version must re-pin these after verifying the new
# plists against the official IPSW; the script fails loudly instead of
# silently staging different firmware metadata.
PINS = {
    'Info.plist': '532f31ab7ed94f420830a624af972183199fff3b699ed61a197cf52bb6eee40b',
    'Options.plist': 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
}
WANTED = tuple(PINS)


class RangeFile(io.RawIOBase):
    """Seekable read-only view of a remote file via HTTP range requests."""

    def __init__(self, url, block=8 << 20):
        self.url, self.block, self.position, self.cache, self.downloaded = url, block, 0, {}, 0
        req = urllib.request.Request(url, headers={'Accept-Encoding': 'identity'}, method='HEAD')
        with urllib.request.urlopen(req, timeout=60) as r:
            if r.status != 200:
                raise SystemExit(f'IPSW HEAD failed: HTTP {r.status}')
            self.size = int(r.headers['Content-Length'])

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self.position

    def seek(self, offset, whence=0):
        self.position = {0: offset, 1: self.position + offset, 2: self.size + offset}[whence]
        return self.position

    def _block(self, index):
        if index not in self.cache:
            start = index * self.block
            end = min(start + self.block, self.size) - 1
            req = urllib.request.Request(self.url, headers={
                'Accept-Encoding': 'identity', 'Range': f'bytes={start}-{end}'})
            with urllib.request.urlopen(req, timeout=120) as r:
                if r.status != 206:
                    raise SystemExit(f'IPSW range {start}-{end}: HTTP {r.status}, want 206')
                data = r.read(end - start + 1)
            if len(data) != end - start + 1:
                raise SystemExit(f'IPSW range {start}-{end}: short read {len(data)}')
            self.downloaded += len(data)
            if len(self.cache) >= 4:
                self.cache.pop(next(iter(self.cache)))
            self.cache[index] = data
        return self.cache[index]

    def readinto(self, buffer):
        want = min(len(buffer), self.size - self.position)
        done = 0
        while done < want:
            index, inside = divmod(self.position, self.block)
            data = self._block(index)[inside:inside + want - done]
            buffer[done:done + len(data)] = data
            done += len(data)
            self.position += len(data)
        return done


def baseband_member(ipsw_zip, cfg):
    manifest = plistlib.loads(ipsw_zip.read('BuildManifest.plist'))
    if (manifest['ProductVersion'], manifest['ProductBuildVersion']) != (cfg['version'], cfg['build']) \
            or cfg['product'] not in manifest['SupportedProductTypes']:
        raise SystemExit(f"IPSW is {manifest['ProductVersion']} ({manifest['ProductBuildVersion']}) for "
                         f"{manifest['SupportedProductTypes']}; profile expects {cfg['version']} "
                         f"({cfg['build']}) for {cfg['product']}")
    for item in manifest['BuildIdentities']:
        if (item['Info']['DeviceClass'] == cfg['device_class']
                and item['Info']['RestoreBehavior'] == 'Erase'
                and int(item['ApChipID'], 16) == cfg['chip_id']
                and int(item['ApBoardID'], 16) == cfg['board_id']):
            return item['Manifest']['BasebandFirmware']['Info']['Path']
    raise SystemExit(f"no Erase build identity for {cfg['device_class']} in this IPSW")


def extract_plists(stream):
    """Stream the .bbfw (a zip) and return {name: bytes} for WANTED entries."""
    found, buf, pos = {}, bytearray(), 0

    def need(n):
        nonlocal pos
        while len(buf) - pos < n:
            chunk = stream.read(1 << 20)
            if not chunk:
                raise SystemExit('unexpected end of .bbfw stream')
            buf.extend(chunk)
        out = bytes(buf[pos:pos + n])
        pos += n
        if pos > (8 << 20):
            del buf[:pos]
            pos = 0
        return out

    def skip(n):
        nonlocal pos
        while n:
            take = min(n, len(buf) - pos)
            if take:
                pos += take
                n -= take
                if pos > (8 << 20):
                    del buf[:pos]
                    pos = 0
            else:
                chunk = stream.read(min(1 << 20, n))
                if not chunk:
                    raise SystemExit('unexpected end of .bbfw stream')
                n -= len(chunk)

    while len(found) < len(WANTED):
        hdr = need(30)
        sig, _ver, flags, method, _mt, _md, crc, comp, uncomp, nl, el = struct.unpack('<IHHHHHIIIHH', hdr)
        if sig != 0x04034b50:
            raise SystemExit(f'.bbfw: bad local header signature {sig:#x} after {sorted(found)}')
        if flags & 0x08:
            raise SystemExit('.bbfw: data-descriptor entries are not supported')
        name = need(nl).decode()
        skip(el)
        base = name.rsplit('/', 1)[-1]
        if base in WANTED and base not in found:
            data = need(comp) if comp else b''
            raw = zlib.decompress(data, -15) if method == 8 else data if method == 0 else None
            if raw is None:
                raise SystemExit(f'.bbfw: {name} uses unsupported compression method {method}')
            if len(raw) != uncomp or zlib.crc32(raw) & 0xffffffff != crc:
                raise SystemExit(f'.bbfw: {name} failed size/CRC check')
            found[base] = raw
        else:
            skip(comp)
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('output', type=pathlib.Path, help='standalone tree to write Baseband/Mav25/ into')
    parser.add_argument('--os', default='ios-27.0.1-24A446-v57ap', help='OS profile under os-profiles/')
    args = parser.parse_args()

    device = pathlib.Path(__file__).resolve().parents[1]
    profile = device / 'os-profiles' / args.os / 'profile.toml'
    cfg = tomllib.loads(profile.read_text())['ipsw']
    print(f"Fetching Mav25 plists from official IPSW {cfg['url']}")
    remote = RangeFile(cfg['url'])
    ipsw_zip = zipfile.ZipFile(remote)
    member = baseband_member(ipsw_zip, cfg)
    base = pathlib.PurePosixPath(member).name
    if not base.startswith('Mav25-') or not base.endswith('.bbfw'):
        raise SystemExit(f'BasebandFirmware member is {member}, expected Firmware/Mav25-*.bbfw')
    version = base[len('Mav25-'):].split('.')[0] + '.' + '.'.join(base[len('Mav25-'):].split('.')[1:3])
    print(f'Streaming {member} (discarding firmware, keeping {", ".join(WANTED)})')
    with ipsw_zip.open(member) as stream:
        plists = extract_plists(stream)

    info = plistlib.loads(plists['Info.plist'])
    ident = info.get('CFBundleIdentifier')
    bb_version = info.get('com.apple.EmbeddedSoftwareRestore.Baseband.Version')
    chip = info.get('com.apple.EmbeddedSoftwareRestore.Baseband.ChipId')
    if ident != 'com.apple.EmbeddedSoftwareRestore.Baseband' or not chip:
        raise SystemExit(f'Info.plist identity mismatch: CFBundleIdentifier={ident!r} ChipId={chip!r}')
    if bb_version != version:
        raise SystemExit(f'Info.plist baseband version {bb_version!r} != .bbfw version {version!r}')
    for name, raw in plists.items():
        digest = hashlib.sha256(raw).hexdigest()
        if digest != PINS[name]:
            raise SystemExit(f'{name} sha256 {digest} != pin {PINS[name]}; '
                             're-verify against the official IPSW and re-pin fetch-mav25-plist.py')

    dest = args.output / 'Baseband' / 'Mav25'
    dest.mkdir(parents=True, exist_ok=True)
    for name in WANTED:
        (dest / name).write_bytes(plists[name])
        print(f'Verified {name} ({len(plists[name])} bytes, sha256={PINS[name][:16]}...) -> {dest / name}')
    print(f'Mav25 {bb_version} (ChipId {chip}) plists ready; {remote.downloaded >> 20} MiB downloaded')


if __name__ == '__main__':
    main()
