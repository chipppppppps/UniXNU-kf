#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-2-Clause-Patent
"""Build build/fuxi-touch-hid/libFuxiTouchHid.a for Xiaomi 13 (fuxi) on V57AP iOS 27 (24A446).

Combines:
  - ShengHidInput (NativeHidInput.cpp) compiled against pinned public IOHIDFamily headers and
    bound to V57AP 24A446 IOHIDDevice (hid-device-24A446-v57ap.json) with full arm64e PAC
    vtable diversity verification and deferred OSMetaClass registration
  - HidInputProbe.cpp (loads IOHIDFamily, starts NativeHidInput + digitizerPairGuard)
  - FuxiTouchProbe.cpp + FuxiFtsTouch (FtsProtocol.c, FtsTouchCore.c) + QcomGeniSpi (GeniSpi.c)
    + QcomRpmh.c (ST FingerTip FTM5 over QUP1 SE4 12 MHz SPI + RPMh ldob12/ldom6 + TLMM IRQ)
"""
import hashlib
import json
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys

ROOT = Path.cwd().resolve()
DEVICE = Path(os.environ.get('UNIXNU_DEVICE') or Path(__file__).resolve().parents[1]).resolve()
sys.path.insert(0, str(ROOT / 'scripts'))
sys.path.insert(0, str(ROOT / 'kits/XnuPrelink'))

from kernel_target import ARCH, IOS_VERSION, TRIPLE

BUILD = os.environ.get('UNIXNU_IPSW_BUILD') or '24A446'
if ARCH != 'arm64e' or IOS_VERSION.split('.')[0] != '27' or BUILD != '24A446':
    raise SystemExit(f'fuxi touch+HID builder supports arm64e iOS 27 (24A446), got {ARCH} {IOS_VERSION} {BUILD}')

OUT = ROOT / 'build/fuxi-touch-hid'
OUT.mkdir(parents=True, exist_ok=True)
OBJ = ROOT / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'

HID_ABI_PATH = Path(__file__).resolve().with_name('hid-device-24A446-v57ap.json')
HID_EVENT_ABI_PATH = Path(__file__).resolve().with_name('hid-event-service-24A446-v57ap.json')
LD_ABI_PATH = Path(__file__).resolve().with_name('legacy-display-24A446-v57ap.json')
hid_abi = json.loads(HID_ABI_PATH.read_text())
hid_event_abi = json.loads(HID_EVENT_ABI_PATH.read_text())
ld_abi = json.loads(LD_ABI_PATH.read_text())

PURE_TARGET = int(ld_abi['pure_target'], 16)


def run(cmd, **kw):
    return subprocess.check_output([str(x) for x in cmd], timeout=300, **kw)


def require(v, why):
    if not v:
        raise SystemExit(why)


def sha(p):
    return hashlib.sha256(Path(p).read_bytes()).hexdigest()


def discriminator(name):
    """clang ptrauth_string_discriminator: SipHash-2-4 with the fixed key, modulo 0xffff, plus one."""
    mask = (1 << 64) - 1
    rotl = lambda x, b: ((x << b) | (x >> (64 - b))) & mask  # noqa: E731
    key = bytes([0xb5, 0xd4, 0xc9, 0xeb, 0x79, 0x10, 0x4a, 0x79, 0x6f, 0xec, 0x8b, 0x1b, 0x42, 0x87, 0x81, 0xd4])
    k0, k1 = struct.unpack('<2Q', key)
    v = [0x736f6d6570736575 ^ k0, 0x646f72616e646f6d ^ k1, 0x6c7967656e657261 ^ k0, 0x7465646279746573 ^ k1]

    def rounds(n):
        for _ in range(n):
            v[0] = (v[0] + v[1]) & mask; v[1] = rotl(v[1], 13) ^ v[0]; v[0] = rotl(v[0], 32)
            v[2] = (v[2] + v[3]) & mask; v[3] = rotl(v[3], 16) ^ v[2]
            v[0] = (v[0] + v[3]) & mask; v[3] = rotl(v[3], 21) ^ v[0]
            v[2] = (v[2] + v[1]) & mask; v[1] = rotl(v[1], 17) ^ v[2]; v[2] = rotl(v[2], 32)

    data = name.encode()
    full = len(data) & ~7
    for i in range(0, full, 8):
        m = struct.unpack_from('<Q', data, i)[0]
        v[3] ^= m; rounds(2); v[0] ^= m
    b = len(data) << 56 & mask
    for i, c in enumerate(data[full:]):
        b |= c << (8 * i)
    v[3] ^= b; rounds(2); v[0] ^= b; v[2] ^= 0xff; rounds(4)
    return (v[0] ^ v[1] ^ v[2] ^ v[3]) % 0xffff + 1


def macho(data):
    """Load commands, segments and sections of an arm64e relocatable object."""
    magic, cpu, _, _, count = struct.unpack_from('<5I', data)
    require(magic == 0xfeedfacf and cpu == 0x100000c, 'arm64e Mach-O object')
    commands, segments, offset = [], [], 32
    for _ in range(count):
        command, size = struct.unpack_from('<2I', data, offset)
        commands.append((command, offset, size))
        if command == 0x19:
            nsects = struct.unpack_from('<I', data, offset + 64)[0]
            sections = []
            for i in range(nsects):
                at = offset + 72 + 80 * i
                va, length, fileoff = struct.unpack_from('<QQI', data, at + 32)
                sections.append({'name': data[at:at + 16].rstrip(b'\0').decode(), 'va': va, 'size': length,
                                 'fileoff': fileoff, 'command_offset': at})
            segments.append({'sections': sections})
        offset += size
    return {'commands': commands, 'segments': segments}


def object_symbols(data):
    commands = macho(data)['commands']
    st = next(p for c, p, _ in commands if c == 2)
    sy, count, strings, _ = struct.unpack_from('<4I', data, st + 8)
    found = []
    for i in range(count):
        ix, kind, _, _, va = struct.unpack_from('<IBBHQ', data, sy + i * 16)
        found.append((data[strings + ix:data.index(b'\0', strings + ix)].decode(), va, kind))
    return found


def object_vtable(data, found, name, count):
    """[(symbol, signed word)] of the first count entries of vtable name (authenticated pointer relocations)."""
    va = next(v for n, v, _ in found if n == name)
    entries = {}
    for segment in macho(data)['segments']:
        for sec in segment['sections']:
            if sec['va'] <= va < sec['va'] + sec['size']:
                ro, rc = struct.unpack_from('<2I', data, sec['command_offset'] + 56)
                for i in range(rc):
                    offset, bits = struct.unpack_from('<2I', data, ro + i * 8)
                    if bits >> 27 & 1 and bits >> 25 & 3 == 3 and bits >> 28 == 11:
                        entries[sec['va'] + offset] = (
                            found[bits & 0xffffff][0],
                            struct.unpack_from('<Q', data, sec['fileoff'] + offset)[0],
                        )
    return [entries.get(va + 16 + i * 8) for i in range(count)]


def compile_from_record(rec, src, dst, extra=(), is_cpp=True):
    cmd, args, i = [], rec['arguments'], 0
    while i < len(args):
        value = args[i]
        if value == rec['file']:
            cmd.append(str(src))
        elif value == '-o':
            cmd += ['-o', str(dst)]
            i += 1
        elif value in ('-MF', '-MT', '-MJ'):
            i += 1
        elif value == '-Xclang' and i + 1 < len(args) and args[i + 1].startswith('-W'):
            i += 1
        elif not value.startswith('-W'):
            cmd.append(value)
        i += 1
    # -Oz: baseband+iris objects no longer fit at -Os (yigezhong011-ops round 70)
    cmd += ['-Oz', '-Wall', '-Wextra', '-Werror', '-Wno-unused-parameter', '-mgeneral-regs-only']
    if is_cpp:
        cmd += ['-Wno-c99-designator', '-Wno-reorder-init-list',
                '-Wno-deprecated-enum-enum-conversion', '-Wno-unnecessary-virtual-specifier']
    cmd += ['-I', str(ROOT / '.cache/xnu-work/osfmk'), *[str(x) for x in extra]]
    run(cmd, cwd=rec['directory'])


def bind_hid_abi(obj_path, abi, expected_vtable, base_token, data_syms, stem_prefix, ios_sdk):
    slide = int(abi['collection_slide'], 16)
    slots = [(int(t, 16), int(d, 16)) for t, d in abi['slots']]
    pure = {i for i, (t, _) in enumerate(slots) if t == PURE_TARGET}
    bindings = {n: int(v, 16) + slide for n, v in abi['bindings'].items()}
    by_diversity = {}
    for i, (_, d) in enumerate(slots):
        by_diversity.setdefault(d, []).append(i)

    raw = obj_path.read_bytes()
    found = object_symbols(raw)
    vtables = [n for n, _, k in found if n.startswith('__ZTV') and k != 1 and '9MetaClassE' not in n]
    require(vtables == [expected_vtable], f'unexpected HID vtables in {obj_path.name}: {vtables}')

    slot_of = {}
    for vt_name in vtables:
        for i, entry in enumerate(object_vtable(raw, found, vt_name, len(slots))):
            if entry and base_token in entry[0]:
                require(slot_of.setdefault(entry[0], i) == i, f'{entry[0]}: one slot in vtable')
    for name in sorted({n for n, _, k in found if k == 1 and base_token in n} - set(bindings)):
        if name in slot_of:
            slot = slot_of[name]
        else:
            matches = by_diversity.get(discriminator(name[1:]), [])
            require(len(matches) == 1, f'{name}: one original {base_token} slot with its discriminator')
            slot = matches[0]
        require(slot not in pure, f'{name}: not an abstract original slot')
        bindings[name] = slots[slot][0] + slide

    for vt_name in vtables:
        entries = object_vtable(raw, found, vt_name, len(slots))
        require(all(entries), f'{vt_name}: at least {len(slots)} {base_token} entries')
        for i, (name, word) in enumerate(entries):
            require(
                word >> 63 and (word >> 48) & 1 and ((word >> 49) & 3) == 0 and ((word >> 32) & 0xffff) == slots[i][1],
                f'{vt_name} slot {i} ({name}) signed with original diversity {slots[i][1]:#x}',
            )
            if base_token in name:
                require(bindings.get(name) == slots[i][0] + slide, f'{vt_name} slot {i} ({name}) matches original entry')

    asm_text, asm_addresses = '.text\n.p2align 2\n', ''
    for name, va in sorted(bindings.items()):
        if name in data_syms:
            asm_addresses += f'.globl {name}\n.set {name}, {va:#x}\n'
        else:
            asm_addresses += f'.globl {name}.original\n.set {name}.original, {va:#x}\n'
            asm_text += f'.globl {name}\n{name}:\n bti c\n b {name}.original\n'
    (OUT / f'{stem_prefix}-bindings.S').write_text(asm_text)
    (OUT / f'{stem_prefix}-addresses.S').write_text(asm_addresses)
    objs = []
    for suffix in ('bindings', 'addresses'):
        stem = f'{stem_prefix}-{suffix}'
        run(['xcrun', 'clang', '-target', TRIPLE, '-isysroot', ios_sdk, '-c', OUT / (stem + '.S'), '-o', OUT / (stem + '.o')])
        objs.append(OUT / (stem + '.o'))
    return bindings, slots, objs


def main():
    cxx_rec = json.loads((OBJ / 'iokit/DEVELOPMENT/IOPlatformExpert.cpo.json').read_text().strip().rstrip(','))
    c_rec = json.loads((OBJ / 'osfmk/DEVELOPMENT/startup.o.json').read_text().strip().rstrip(','))
    bsd_rec = json.loads((OBJ / 'bsd/DEVELOPMENT/kern_exec.o.json').read_text().strip().rstrip(','))

    hid_refer = (ROOT / 'refer/IOHIDFamily').resolve()
    fts_refer = (ROOT / 'refer/FuxiFtsTouch').resolve()
    sheng_hid_refer = (ROOT / 'refer/ShengHidInput').resolve()
    geni_spi_dir = (ROOT / 'drivers/QcomGeniSpi').resolve()
    for p, label in (
        (hid_refer / 'IOHIDFamily/IOHIDDevice.h', 'refer/IOHIDFamily'),
        (fts_refer / 'FtsProtocol.c', 'refer/FuxiFtsTouch'),
        (sheng_hid_refer / 'NativeHidInput.cpp', 'refer/ShengHidInput'),
        (geni_spi_dir / 'GeniSpi.c', 'drivers/QcomGeniSpi'),
    ):
        require(p.is_file(), f'missing required source {p} ({label})')

    # Stage public IOHIDFamily headers + MacOSX SDK TargetConditionals / Kernel.framework headers.
    macos_sdk = Path(run(['xcrun', '--sdk', 'macosx', '--show-sdk-path'], text=True).strip())
    ios_sdk = Path(run(['xcrun', '--sdk', 'iphoneos', '--show-sdk-path'], text=True).strip())
    include = OUT / 'headers/include'
    if include.exists():
        shutil.rmtree(include)
    for src_dir, rel in (
        (hid_refer / 'IOHIDFamily', 'IOKit/hid'),
        (hid_refer / 'IOHIDSystem/IOKit/hidsystem', 'IOKit/hidsystem'),
    ):
        dst_dir = include / rel
        dst_dir.mkdir(parents=True, exist_ok=True)
        for h in sorted(src_dir.glob('*.h')):
            shutil.copyfile(h, dst_dir / h.name)
    shutil.copyfile(macos_sdk / 'usr/include/TargetConditionals.h', include / 'TargetConditionals.h')
    sdk_kernel = macos_sdk / 'System/Library/Frameworks/Kernel.framework/Versions/A/Headers'

    # Stage NativeHidInput.cpp with Xiaomi 13 (1080x2400 @3x portrait) edge gesture thresholds
    # AND native ADSP/SPU IOHIDDevice sensor mode (accel, gyro, mag, proximity, orientation + AppleSPULib 'ashd').
    nhi_src_text = (sheng_hid_refer / 'NativeHidInput.cpp').read_text()
    old_edge = 'static const int32_t kEdgeX=48*65536/3048,kEdgeY=48*65536/2032;'
    new_edge = 'static const int32_t kEdgeX=72*65536/1080,kEdgeY=96*65536/2400;'
    require(old_edge in nhi_src_text, 'NativeHidInput.cpp missing expected kEdgeX/kEdgeY line')
    nhi_src_text = nhi_src_text.replace(old_edge, new_edge, 1)

    def sensor_patch(text, old, new):
        require(text.count(old) == 1, f'NativeHidInput.cpp sensor patch anchor: {old[:60]}')
        return text.replace(old, new, 1)

    nhi_src_text = sensor_patch(
        nhi_src_text,
        'class NativeHidInput : public IOHIDDevice {',
        'extern "C" const uint8_t *fuxi_sensor_descriptor(int kind,size_t *length);\n'
        'extern "C" void fuxi_sensor_hid_feature(int kind,const uint8_t *report,uint32_t length);\n'
        'extern "C" const char *fuxi_sensor_product(int kind);\n'
        'extern "C" void fuxi_sensor_hid_set_sink(int kind,void (*sink)(void *,const uint8_t *,uint32_t),void *context);\n'
        'extern "C" IOReturn fuxi_spu_client_open(IOService *,task_t,void *,UInt32,OSDictionary *,IOUserClient **);\n'
        'class NativeHidInput : public IOHIDDevice {',
    )
    nhi_src_text = sensor_patch(
        nhi_src_text,
        '    void setTouchOnly() {touchOnly=true;}',
        '    int sensorKind=-1;\n'
        '    uint8_t sensorFeat[32]={2};\n'
        '    size_t sensorFeatLen=9;\n'
        '    static IOReturn sensorAction(OSObject *owner,void *a0,void *a1,void *,void *) {\n'
        '        NativeHidInput *self=static_cast<NativeHidInput *>(owner);\n'
        '        if(!self || !a0 || !a1)return kIOReturnBadArgument;\n'
        '        IOBufferMemoryDescriptor *m=IOBufferMemoryDescriptor::withBytes(a0,(uintptr_t)a1,kIODirectionNone);\n'
        '        if(!m)return kIOReturnNoMemory;\n'
        '        IOReturn r=self->handleReport(m,kIOHIDReportTypeInput);m->release();return r;\n'
        '    }\n'
        '    static void sensorNotify(void *context,const uint8_t *report,uint32_t length) {\n'
        '        NativeHidInput *self=static_cast<NativeHidInput *>(context);\n'
        '        if(self && self->inputLoop)self->inputLoop->runAction(&NativeHidInput::sensorAction,self,(void *)report,(void *)(uintptr_t)length);\n'
        '    }\n'
        '    void setSensor(int kind) {sensorKind=kind;}\n'
        '    IOReturn getReport(IOMemoryDescriptor *report,IOHIDReportType type,IOOptionBits options=0) override {\n'
        '        if(sensorKind<0)return IOHIDDevice::getReport(report,type,options);\n'
        '        if(!report || type!=kIOHIDReportTypeFeature)return kIOReturnSuccess;\n'
        '        if(report->prepare()!=kIOReturnSuccess)return kIOReturnError;\n'
        '        size_t n=report->getLength();if(n>sizeof sensorFeat)n=sizeof sensorFeat;\n'
        '        uint8_t tmp[32]={};size_t copyLen=n<sensorFeatLen?n:sensorFeatLen;\n'
        '        if(copyLen)memcpy(tmp,sensorFeat,copyLen);\n'
        '        report->writeBytes(0,tmp,n);report->complete();return kIOReturnSuccess;\n'
        '    }\n'
        '    IOReturn setReport(IOMemoryDescriptor *report,IOHIDReportType type,IOOptionBits options=0) override {\n'
        '        if(sensorKind<0)return IOHIDDevice::setReport(report,type,options);\n'
        '        if(!report || type!=kIOHIDReportTypeFeature)return kIOReturnSuccess;\n'
        '        uint8_t r[32]={};size_t n=report->getLength();if(n>sizeof r)n=sizeof r;\n'
        '        if(report->prepare()!=kIOReturnSuccess)return kIOReturnError;\n'
        '        report->readBytes(0,r,n);report->complete();\n'
        '        if(n){memcpy(sensorFeat,r,n);sensorFeatLen=n;}\n'
        '        fuxi_sensor_hid_feature(sensorKind,r,(uint32_t)n);return kIOReturnSuccess;\n'
        '    }\n'
        '    IOReturn newUserClient(task_t task,void *security,UInt32 type,OSDictionary *properties,IOUserClient **handler) override {\n'
        '        if(sensorKind==6 && type==0x61736864)return fuxi_spu_client_open(this,task,security,type,properties,handler);\n'
        '        return IOHIDDevice::newUserClient(task,security,type,properties,handler);\n'
        '    }\n'
        '    void setTouchOnly() {touchOnly=true;}',
    )
    old_transport = 'OSString *newTransportString() const override {return OSString::withCString(touchOnly?"SPI":"Virtual");}'
    new_transport = 'OSString *newTransportString() const override {return OSString::withCString(sensorKind>=0?"ADSP":touchOnly?"SPI":"Virtual");}'
    if old_transport in nhi_src_text:
        nhi_src_text = sensor_patch(nhi_src_text, old_transport, new_transport)
    else:
        old_transport_multiline = '''OSString *newTransportString() const override {
        if (powerKeyOnly) return OSString::withCString("SPMI");
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        if (penOnly || penPointerOnly) return OSString::withCString("SPI");
#endif
        return OSString::withCString(touchOnly?"SPI":"Virtual");
    }'''
        new_transport_multiline = '''OSString *newTransportString() const override {
        if (sensorKind>=0) return OSString::withCString("ADSP");
        if (powerKeyOnly) return OSString::withCString("SPMI");
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        if (penOnly || penPointerOnly) return OSString::withCString("SPI");
#endif
        return OSString::withCString(touchOnly?"SPI":"Virtual");
    }'''
        nhi_src_text = sensor_patch(nhi_src_text, old_transport_multiline, new_transport_multiline)
    old_product = 'OSString *newProductString() const override {return OSString::withCString(touchOnly?'
    new_product = 'OSString *newProductString() const override {return OSString::withCString(sensorKind>=0?fuxi_sensor_product(sensorKind):touchOnly?'
    if old_product in nhi_src_text:
        nhi_src_text = sensor_patch(nhi_src_text, old_product, new_product)
    else:
        old_product_multiline = '''OSString *newProductString() const override {
        if (powerKeyOnly) return OSString::withCString("Native Consumer Power/Volume Keys");
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        if (penOnly) return OSString::withCString("Sheng Focus Pen Digitizer");
        if (penPointerOnly) return OSString::withCString("Sheng Focus Pen Contact");
#endif
        return OSString::withCString(touchOnly?"Offline touch digitizer":"Offline HID input probe");
    }'''
        new_product_multiline = '''OSString *newProductString() const override {
        if (sensorKind>=0) return OSString::withCString(fuxi_sensor_product(sensorKind));
        if (powerKeyOnly) return OSString::withCString("Native Consumer Power/Volume Keys");
#if defined(XNU_TARGET_OS_OSX) && XNU_TARGET_OS_OSX
        if (penOnly) return OSString::withCString("Sheng Focus Pen Digitizer");
        if (penPointerOnly) return OSString::withCString("Sheng Focus Pen Contact");
#endif
        return OSString::withCString(touchOnly?"Offline touch digitizer":"Offline HID input probe");
    }'''
        nhi_src_text = sensor_patch(nhi_src_text, old_product_multiline, new_product_multiline)
    nhi_src_text = sensor_patch(
        nhi_src_text,
        '        if(!out)return kIOReturnBadArgument;\n',
        '        if(!out)return kIOReturnBadArgument;\n'
        '        if(sensorKind>=0) {\n'
        '            size_t n=0;const uint8_t *d=fuxi_sensor_descriptor(sensorKind,&n);\n'
        '            *out=d?IOBufferMemoryDescriptor::withBytes(d,n,kIODirectionNone):nullptr;\n'
        '            return *out?kIOReturnSuccess:kIOReturnNoMemory;\n'
        '        }\n',
    )
    nhi_src_text = sensor_patch(
        nhi_src_text,
        '        inputLoop=IOWorkLoop::workLoop();if(!inputLoop)return false;\n',
        '        inputLoop=IOWorkLoop::workLoop();if(!inputLoop)return false;\n'
        '        if(sensorKind>=0) {\n'
        '            setProperty("Built-In",true);\n'
        '            if(sensorKind==4)setProperty("Placement",1u,32);\n'
        '            if(sensorKind==6) {\n'
        '                OSDictionary *types=OSDictionary::withCapacity(1);OSString *path=OSString::withCString("AppleSPU.kext/PlugIns/AppleSPULib.plugin");\n'
        '                if(types && path && types->setObject("7ACF5332-1A35-4893-87CB-BA64E1887FAE",path))setProperty("IOCFPlugInTypes",types);\n'
        '                OSSafeReleaseNULL(types);OSSafeReleaseNULL(path);\n'
        '                setProperty("NativeSandboxGrantProcess","backboardd,locationd");\n'
        '            }\n'
        '            if(!IOHIDDevice::start(provider))return false;\n'
        '            fuxi_sensor_hid_set_sink(sensorKind,&NativeHidInput::sensorNotify,this);\n'
        '            return true;\n'
        '        }\n',
    )
    nhi_src_text = sensor_patch(
        nhi_src_text,
        '    void stop(IOService *provider) override {\n',
        '    void stop(IOService *provider) override {\n'
        '        if(sensorKind>=0){fuxi_sensor_hid_set_sink(sensorKind,nullptr,nullptr);IOHIDDevice::stop(provider);return;}\n',
    )
    nhi_src_text += '\nextern "C" IOService *native_hid_sensor_allocate(int kind) {NativeHidInput *device=new NativeHidInput;if(device)device->setSensor(kind);return device;}\n'
    staged_nhi = OUT / 'NativeHidInput.cpp'
    staged_nhi.write_text(nhi_src_text)

    # Compile NativeHidInput.cpp against public IOHIDFamily headers and verify exact V57AP PAC vtable.
    nhi_obj = OUT / 'NativeHidInput.o'
    compile_from_record(
        cxx_rec,
        staged_nhi,
        nhi_obj,
        extra=['-DNATIVE_HID_SOURCE_API=1', '-I', include, '-idirafter', sdk_kernel],
        is_cpp=True,
    )
    hid_bindings, hid_slots, hid_bind_objs = bind_hid_abi(
        nhi_obj,
        hid_abi,
        '__ZTV14NativeHidInput',
        '11IOHIDDevice',
        {'__ZN11IOHIDDevice10gMetaClassE', '__ZTV11IOHIDDevice'},
        'hid',
        ios_sdk,
    )

    llvm = Path(run(['brew', '--prefix', 'llvm'], text=True).strip()) / 'bin'
    hid_late = OUT / 'NativeHidInput.late.o'
    run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_NativeHidInput.cpp', nhi_obj, hid_late])

    # Compile FuxiHidButtons.cpp (native in-kernel IOHIDEventService subclass for hardware buttons)
    # against public IOHIDFamily headers and verify exact V57AP 24A446 IOHIDEventService PAC vtable.
    pkg = DEVICE / 'package'
    btn_obj = OUT / 'FuxiHidButtons.o'
    compile_from_record(
        cxx_rec,
        pkg / 'FuxiHidButtons.cpp',
        btn_obj,
        extra=['-DNATIVE_HID_SOURCE_API=1', '-Wno-deprecated-declarations', '-I', include, '-idirafter', sdk_kernel],
        is_cpp=True,
    )
    hid_event_bindings, hid_event_slots, hid_event_bind_objs = bind_hid_abi(
        btn_obj,
        hid_event_abi,
        '__ZTV14FuxiHidButtons',
        '17IOHIDEventService',
        {'__ZN17IOHIDEventService10gMetaClassE', '__ZTV17IOHIDEventService'},
        'hid-event',
        ios_sdk,
    )
    btn_late = OUT / 'FuxiHidButtons.late.o'
    run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_FuxiHidButtons.cpp', btn_obj, btn_late])

    # Compile HidInputProbe, FuxiTouchProbe, FuxiFtsTouch, QcomGeniSpi, and QcomRpmh.
    touch_inc = ['-I', pkg, '-I', fts_refer, '-I', geni_spi_dir]
    compile_from_record(cxx_rec, pkg / 'HidInputProbe.cpp', OUT / 'HidInputProbe.o', extra=['-I', pkg], is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'FuxiTouchProbe.cpp', OUT / 'FuxiTouchProbe.o', extra=touch_inc, is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'FuxiButtonProbe.cpp', OUT / 'FuxiButtonProbe.o', extra=['-I', pkg], is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'FuxiHapticsProbe.cpp', OUT / 'FuxiHapticsProbe.o', extra=['-I', pkg], is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'FuxiFlashProbe.cpp', OUT / 'FuxiFlashProbe.o', extra=['-I', pkg], is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'FuxiSleep.cpp', OUT / 'FuxiSleep.o', extra=['-I', pkg, '-I', ROOT / 'drivers/ArmCpu'], is_cpp=True)
    # Panel brightness (DSI DCS, boot-arg backlight=1): the service's static initializer runs from FuxiBacklightProbe between
    # preModLoad and postModLoad, so it is taken out of __mod_init_func and made global, as for NativeHidInput.
    compile_from_record(cxx_rec, pkg / 'FuxiBacklight.cpp', OUT / 'FuxiBacklight.o', extra=['-I', pkg], is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'FuxiBacklightProbe.cpp', OUT / 'FuxiBacklightProbe.o', extra=['-I', pkg], is_cpp=True)
    run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_FuxiBacklight.cpp', OUT / 'FuxiBacklight.o', OUT / 'FuxiBacklight.late.o'])

    # WiFi (Ath12kWifi + WCN7850 AWDL/AirDrop + board code, boot-arg wifi=5, awdl=1 default / awdl=0 opt-out):
    # WifiProbe drives PCIe0, WCN7850 power and MHI; WifiNet owns en0 + awdl0 + IO80211P2PInterface +
    # IO80211APIUserClient (registered late); WifiAwdl bridges Apple80211 AWDL IOCTLs & datapath to Ath12kWifi.
    wifi_dir = Path(os.environ.get('ATH12K_WIFI_DIR') or ROOT / 'drivers/Ath12kWifi')
    require((wifi_dir / 'include/nw_abi.h').is_file(), f'missing {wifi_dir}/include/nw_abi.h (Ath12kWifi)')
    wifi_inc = ['-I', pkg, '-I', wifi_dir / 'include', '-Wno-error', '-w', '-Oz']
    compile_from_record(cxx_rec, pkg / 'WifiProbe.cpp', OUT / 'WifiProbe.o', extra=wifi_inc, is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'WifiNet.cpp', OUT / 'WifiNet.o', extra=wifi_inc, is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'WifiAwdl.cpp', OUT / 'WifiAwdl.o', extra=wifi_inc, is_cpp=True)
    run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_WifiNet.cpp', OUT / 'WifiNet.o', OUT / 'WifiNet.late.o'])
    wifi_objects = [OUT / 'WifiProbe.o', OUT / 'WifiNet.late.o', OUT / 'WifiAwdl.o']
    for src in (pkg / 'MhiBoot.c', pkg / 'FuxiWifiGlue.c'):
        compile_from_record(c_rec, src, OUT / (src.stem + '.o'), extra=wifi_inc, is_cpp=False)
        wifi_objects.append(OUT / (src.stem + '.o'))
    wifi_objects += [Path(line.split(' ', 1)[1]) for line in subprocess.check_output(['python3', str(ROOT / 'scripts/build-ath12k-wifi.py'), str(wifi_dir), str(OUT / 'ath12k-wifi')], timeout=3600,
                                                                 text=True).splitlines() if line.startswith('OBJ ')]

    # ADSP + PMIC GLINK Battery + Audio (AdspProbe.cpp default adsp=2; BatteryProbe.cpp; AudioProbe.cpp default audio=3).
    # ShengBattery and ShengAudioService register their IOKit subclasses late between preModLoad and postModLoad.
    adsp_inc = ['-I', pkg, '-Wno-error', '-w']
    adsp_oz = adsp_inc + ['-Oz']
    compile_from_record(cxx_rec, pkg / 'AdspProbe.cpp', OUT / 'AdspProbe.o', extra=adsp_oz, is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'BatteryProbe.cpp', OUT / 'BatteryProbe.o', extra=adsp_inc, is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'ShengBattery.cpp', OUT / 'ShengBattery.o', extra=adsp_inc, is_cpp=True)
    run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_ShengBattery.cpp', OUT / 'ShengBattery.o', OUT / 'ShengBattery.late.o'])
    compile_from_record(cxx_rec, pkg / 'AudioProbe.cpp', OUT / 'AudioProbe.o', extra=adsp_inc, is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'ShengAudioService.cpp', OUT / 'ShengAudioService.o', extra=adsp_inc, is_cpp=True)
    run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_ShengAudioService.cpp', OUT / 'ShengAudioService.o', OUT / 'ShengAudioService.late.o'])
    compile_from_record(cxx_rec, pkg / 'FuxiCamSensorProbe.cpp', OUT / 'FuxiCamSensorProbe.o', extra=adsp_oz, is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'FuxiCameraProbe.cpp', OUT / 'FuxiCameraProbe.o', extra=adsp_oz, is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'FuxiCameraService.cpp', OUT / 'FuxiCameraService.o', extra=adsp_oz, is_cpp=True)
    run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_FuxiCameraService.cpp', OUT / 'FuxiCameraService.o', OUT / 'FuxiCameraService.late.o'])
    # SM8550 ADSP/SSC QSH sensors stack (FastRPC reverse file service + QRTR/SSC + AppleSPU 'ashd' UserClient).
    compile_from_record(cxx_rec, pkg / 'FuxiSensorsRpc.cpp', OUT / 'FuxiSensorsRpc.o', extra=adsp_oz, is_cpp=True)
    compile_from_record(cxx_rec, pkg / 'FuxiSpuClient.cpp', OUT / 'FuxiSpuClient.o', extra=adsp_oz, is_cpp=True)
    run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_FuxiSpuClient.cpp', OUT / 'FuxiSpuClient.o', OUT / 'FuxiSpuClient.late.o'])
    compile_from_record(bsd_rec, pkg / 'AdspFirmware.c', OUT / 'AdspFirmware.o', extra=adsp_oz, is_cpp=False)
    compile_from_record(bsd_rec, pkg / 'fuxi_sensors.c', OUT / 'fuxi_sensors.o', extra=adsp_oz, is_cpp=False)
    adsp_battery_objects = [
        OUT / 'AdspProbe.o',
        OUT / 'BatteryProbe.o',
        OUT / 'ShengBattery.late.o',
        OUT / 'AudioProbe.o',
        OUT / 'ShengAudioService.late.o',
        OUT / 'FuxiCamSensorProbe.o',
        OUT / 'FuxiCameraProbe.o',
        OUT / 'FuxiCameraService.late.o',
        OUT / 'FuxiSensorsRpc.o',
        OUT / 'FuxiSpuClient.late.o',
        OUT / 'AdspFirmware.o',
        OUT / 'fuxi_sensors.o',
    ]
    # Baseband (yigezhong011-ops/ios-fuxi) supplies the SM8550 MPSS stack and now replaces the
    # GNSS-only modem probe; compiled in the baseband section below.
    for src in (
        pkg / 'FatVolume.c',
        pkg / 'QcomGlink.c',
        pkg / 'QcomMdt.c',
        pkg / 'QcomQmp.c',
        pkg / 'QcomQrtr.c',
        pkg / 'QcomSmem.c',
        pkg / 'QcomSmp2p.c',
        pkg / 'ShengQrtr.c',
        pkg / 'ShengBattmgr.c',
        pkg / 'ShengChargeAuth.c',
        pkg / 'GeniI2c.c',
        pkg / 'FuxiCs35l41.c',
        pkg / 'ShengGpr.c',
        pkg / 'ShengAudioReach.c',
        pkg / 'FuxiAudioRt.c',
        pkg / 'SensorsRpc.c',
        pkg / 'SensorsPack.c',
        pkg / 'SensorsSsc.c',
        pkg / 'SensorsPb.c',
        pkg / 'SensorsCore.c',
        pkg / 'SensorsFixed.c',
        pkg / 'SensorsOrient.c',
        pkg / 'SensorsHid.c',
        pkg / 'FuxiSensorsHidLog.c',
        pkg / 'SensorsCompassStub.c',
    ):
        dst = OUT / (src.stem + '.o')
        compile_from_record(c_rec, src, dst, extra=adsp_oz, is_cpp=False)
        adsp_battery_objects.append(dst)

    # Video (round 70): sheng's QcomIris (the SM8550 iris VPU, the same block on fuxi), its decoder device and VideoToolbox's
    # paravirtualized codec host; fuxi's own signed vpu30_4v.mbn (odm partition) from the Data addon, the 0x9bb00000 7 MiB carveout.
    iris = DEVICE / 'drivers/QcomIris'
    video_objects = [Path(line.split(' ', 1)[1]) for line in subprocess.check_output(['python3', str(DEVICE / 'scripts/build-qcom-iris.py'),
        str(iris), str(OUT / 'qcom-iris'), '--tree', str(ROOT)], timeout=3600, text=True).splitlines() if line.startswith('OBJ ')]
    plat = ROOT / 'kits/Sm8550Platform'
    for stem in ('Sm8550VideoCc', 'Sm8550AppsSmmu'):
        compile_from_record(c_rec, plat / (stem + '.c'), OUT / (stem + '.o'), extra=['-I', plat, '-I', ROOT / 'kits/ArmSmmu4K', '-Oz'], is_cpp=False)
        video_objects.append(OUT / (stem + '.o'))
    iris_inc = ['-I', pkg, '-I', iris / 'include', '-I', iris / 'kernel', '-I', iris / 'shim', '-I', iris / 'deps/linux/drivers/media/platform/qcom/iris',
                '-I', plat, '-I', ROOT / 'kits/ArmSmmu4K', '-Oz']
    for src in (pkg / 'VideoProbe.cpp', pkg / 'VideoToolboxProbe.cpp', iris / 'kernel/IrisMedia.cpp', iris / 'kernel/VtHost.cpp', iris / 'kernel/VtParavirt.cpp'):
        compile_from_record(cxx_rec, src, OUT / (src.stem + '.o'), extra=iris_inc, is_cpp=True)
    run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
         '--globalize-symbol=__GLOBAL__sub_I_VtParavirt.cpp', OUT / 'VtParavirt.o', OUT / 'VtParavirt.late.o'])
    video_objects += [OUT / 'VideoProbe.o', OUT / 'VideoToolboxProbe.o', OUT / 'IrisMedia.o', OUT / 'VtHost.o', OUT / 'VtParavirt.late.o']

    # Bluetooth (UniXNU/QcaBluetooth over QUP2 SE6 GENI UART14 + SM8550 Sm8550Gcc/GeniUart/QupDma):
    # resolved from the assembled tree (board.toml component "QcaBluetooth"), matching Ath12kWifi.
    qbt_dir = Path(os.environ.get('QCA_BLUETOOTH_DIR') or ROOT / 'drivers/QcaBluetooth')
    require((qbt_dir / 'include/qbt.h').is_file(), f'missing {qbt_dir}/include/qbt.h (QcaBluetooth)')
    plat_dir = ROOT / 'kits/Sm8550Platform'
    bt_objects = [
        Path(line.split(' ', 1)[1])
        for line in subprocess.check_output(
            [sys.executable, str(DEVICE / 'scripts/build-qca-bluetooth.py'),
             str(qbt_dir), str(OUT / 'qca-bluetooth'), '--tree', str(ROOT)],
            timeout=3600, text=True,
        ).splitlines()
        if line.startswith('OBJ ')
    ]
    bt_inc = ['-I', pkg, '-I', qbt_dir / 'include', '-I', plat_dir, '-I', ROOT / 'kits/ArmSmmu4K', '-Wno-error', '-w']
    compile_from_record(cxx_rec, pkg / 'BluetoothProbe.cpp', OUT / 'BluetoothProbe.o', extra=bt_inc, is_cpp=True)
    bt_objects.append(OUT / 'BluetoothProbe.o')  # BluetoothFirmware.c is built by build-sheng-source-storage.py

    # Baseband (yigezhong011-ops/ios-fuxi Stage 7: FuxiModem + fuxi_ipa + COACHZ bridge;
    # dormant unless boot-arg fuxi-modem=1 (survey) or fuxi-modem=15 (bring-up) is set).
    FUXI_MODEM_CONST_TO_DATA = {
        'FuxiModemProbe', 'FuxiModemRmtfs', 'FuxiModemTftp', 'ModemGlink', 'modem_qrtr',
        'fuxi_modem', 'fuxi_ipa', 'FuxiModemFirmware', 'FuxiRpmhCorner', 'FuxiModemStubs', 'coachz_baseband',
    }
    def modem_const_to_data(stem, obj):
        if stem in FUXI_MODEM_CONST_TO_DATA:
            tmp = Path(str(obj) + '.r.o')
            run(['xcrun', 'ld', '-r', '-arch', 'arm64e',
                 '-rename_section', '__DATA', '__const', '__DATA', '__data', str(obj), '-o', str(tmp)])
            tmp.replace(obj)
    modem_inc = ['-I', pkg, '-I', plat, '-I', ROOT / 'kits/ArmSmmu4K', '-Oz', '-Wno-error', '-w']
    modem_objects = []
    for src_name in ('FuxiModemProbe.cpp', 'FuxiModemRmtfs.cpp', 'FuxiModemTftp.cpp', 'coachz_baseband.cpp'):
        src_p = pkg / src_name
        dst = OUT / (src_p.stem + '.o')
        compile_from_record(cxx_rec, src_p, dst, extra=modem_inc, is_cpp=True)
        modem_const_to_data(src_p.stem, dst)
        if src_p.stem == 'coachz_baseband':
            late = OUT / 'coachz_baseband.late.o'
            run([llvm / 'llvm-objcopy', '--remove-section=__DATA,__mod_init_func',
                 '--globalize-symbol=__GLOBAL__sub_I_coachz_baseband.cpp', dst, late])
            dst = late
        modem_objects.append(dst)
    for src_name in ('ModemGlink.c', 'modem_qrtr.c', 'fuxi_modem.c', 'fuxi_ipa.c', 'FuxiModemFirmware.c', 'FuxiRpmhCorner.c', 'FuxiModemStubs.c'):
        src_p = pkg / src_name
        dst = OUT / (src_p.stem + '.o')
        rec = bsd_rec if src_name in ('fuxi_modem.c', 'fuxi_ipa.c', 'FuxiModemFirmware.c') else c_rec
        compile_from_record(rec, src_p, dst, extra=modem_inc, is_cpp=False)
        modem_const_to_data(src_p.stem, dst)
        modem_objects.append(dst)

    c_objects = []
    for src in (
        fts_refer / 'FtsProtocol.c',
        fts_refer / 'FtsTouchCore.c',
        geni_spi_dir / 'GeniSpi.c',
        pkg / 'QcomRpmh.c',
    ):
        dst = OUT / (src.stem + '.o')
        compile_from_record(c_rec, src, dst, extra=touch_inc, is_cpp=False)
        c_objects.append(dst)

    archive = OUT / 'libFuxiTouchHid.a'
    archive.unlink(missing_ok=True)
    objects = [
        hid_late,
        *hid_bind_objs,
        btn_late,
        *hid_event_bind_objs,
        OUT / 'HidInputProbe.o',
        OUT / 'FuxiTouchProbe.o',
        OUT / 'FuxiButtonProbe.o',
        OUT / 'FuxiHapticsProbe.o',
        OUT / 'FuxiFlashProbe.o',
        OUT / 'FuxiSleep.o',
        OUT / 'FuxiBacklight.late.o',
        OUT / 'FuxiBacklightProbe.o',
        *c_objects,
        *wifi_objects,
        *adsp_battery_objects,
        *video_objects,
        *bt_objects,
        *modem_objects,
    ]
    run(['xcrun', 'ar', 'rcs', archive, *objects])
    (OUT / 'build-report.json').write_text(json.dumps({
        'kernelcache_sha256': hid_abi['kernelcache_sha256'],
        'vtable': hid_abi['vtable'],
        'slots': len(hid_slots),
        'bindings': {n: hex(v) for n, v in sorted(hid_bindings.items())},
        'event_service_vtable': hid_event_abi['vtable'],
        'event_service_slots': len(hid_event_slots),
        'event_service_bindings': {n: hex(v) for n, v in sorted(hid_event_bindings.items())},
        'archive_sha256': sha(archive),
    }, indent=2) + '\n')
    print(f'Built fuxi FTM5 touch + V57AP {BUILD} HID archive: {len(hid_bindings)} IOHIDDevice + {len(hid_event_bindings)} IOHIDEventService bindings, {len(objects)} objects')


if __name__ == '__main__':
    main()
