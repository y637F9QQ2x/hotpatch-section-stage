# hotpatch-section-stage

Payload staging into MEM_IMAGE memory via the kernel hot-patch section creation path.

## Primitive chain

This BOF chains two under-documented behaviors in the Windows kernel hot-patch
infrastructure to stage arbitrary data into image-backed memory:

1. **NtManageHotPatch class 10** (ManageHotPatchCreatePatchSection) creates a
   kernel section object through `ntoskrnl!KiManageHotPatch` ->
   `KiHpCreatePatchSection` -> `MiCreateSection`. This code path is entirely
   separate from the standard `NtCreateSection` dispatch. The
   `BaseImageAddress` parameter ties the section to a loaded image, giving the
   resulting pages MEM_IMAGE memory type.

2. The returned section handle is a standard kernel section object that accepts
   `NtMapViewOfSection`. The mapped view inherits MEM_IMAGE provenance from the
   hot-patch creation path, so return addresses pointing into this memory pass
   EDR memory-provenance checks that flag MEM_PRIVATE regions.

The full chain:

```
NtManageHotPatch(10)  ->  SectionHandle
  -> NtMapViewOfSection (local, PAGE_READWRITE)
  -> MEM_IMAGE view
  -> write payload into view
  -> operator retrieves or executes from image-backed memory
```

The mapped view persists in the process until explicitly unmapped. The section
handle is closed after mapping to minimize handle table footprint. The operator
can then execute shellcode from or read staged data from the MEM_IMAGE region
using a subsequent BOF.

## Usage

Argument format for `bof_exec` / `inline-execute`:

```
bof_exec hotpatch_section_stage.x64.o b:<payload_file>
```

The single argument is the payload data as a binary blob (`b` format in
Cobalt Strike argument packing, `BeaconDataExtract` on the BOF side).

Maximum payload size: 4 MB.

Output on success:

```
type: image
staged <N> bytes at 0x<addr> (view 0x<size>)
```

The `type: image` line confirms the mapped region has MEM_IMAGE provenance.
The base address can be passed to a follow-up BOF for read or execute.

Output on error:

| Code | Meaning                                        |
|------|------------------------------------------------|
| e1   | Could not locate image base from PEB           |
| e2   | NtManageHotPatch failed (NTSTATUS hex always shown) |
| e3   | Section handle returned as null                |
| e4   | NtMapViewOfSection failed (NTSTATUS in hex)    |
| e5   | NtQueryVirtualMemory failed (NTSTATUS in hex)  |

If called with no arguments, the BOF prints "no args" and exits cleanly.

## Build

Requires MinGW-w64 (x86_64-w64-mingw32-gcc). The Makefile expects the
toolchain at `C:/msys64/mingw64/bin/`.

```
make            # build hotpatch_section_stage.x64.o
make verify     # run OPSEC checks (CRT helpers, DFR symbols, strings)
make clean      # remove build artifacts
```

The build strips all local symbols with `objcopy --strip-unneeded`. The
resulting object exports only `go` plus three Beacon imports
(`BeaconDataParse`, `BeaconDataExtract`, `BeaconPrintf`).

Shared infrastructure headers from `src/common/`:

- `resolve.h` - PEB walk + DJB2 hash module/export resolution (zero strings)
- `spoof.h` - return address spoofing trampoline
- `syscall.h` - Hell's Hall SSN resolution + indirect syscall dispatch

## Supported Windows versions

| Build | Status |
|-------|--------|
| Windows 11 24H2 RTM (build 26100) | Tested, functional |
| Windows 11 Insider Dev (build 29728+) | Broken - NtManageHotPatch returns STATUS_ACCESS_VIOLATION for all callers |
| Earlier builds (pre-26100) | Not supported - NtManageHotPatch class 10 does not exist |

x64 only.

The NtManageHotPatch class 10 path was introduced in the hot-patch
infrastructure added to Windows 11 24H2. Earlier Windows builds do not
have this code path and will return STATUS_INVALID_PARAMETER or
STATUS_NOT_SUPPORTED.

On Dev channel builds 29728+, the kernel handler for NtManageHotPatch
returns STATUS_ACCESS_VIOLATION (0xC0000005) for all callers regardless
of parameters, class number, or privilege level (including SYSTEM). This
indicates Microsoft has modified the kernel handler to block user-mode
hot-patch management entirely on these builds. The technique is not
recoverable through structure layout changes alone.

## OPSEC profile

### Syscall discipline

All NT API calls use indirect syscalls through the Hell's Hall SSN resolution
engine (combined Hell's Gate + Tartarus Gate). The `syscall` instruction
executes from a legitimate address within ntdll.dll, not from the BOF's own
memory. Return address spoofing is applied via the spoof.h trampoline.

Module and API resolution uses PEB walk with DJB2 hashing. No plaintext API
names or module names appear in the binary.

### ETW-TI kernel events generated

| Event                 | Generated? | Notes                                   |
|-----------------------|------------|-----------------------------------------|
| ALLOCVM_REMOTE        | No         | No remote memory allocation              |
| ALLOCVM_LOCAL         | No         | No NtAllocateVirtualMemory call          |
| WRITEVM_REMOTE        | No         | Payload written via mapped view, not NtWriteVirtualMemory |
| PROTECTEXECVM         | No         | No NtProtectVirtualMemory call           |
| MapViewRemote         | No         | Mapping is local (NtCurrentProcess), not cross-process |
| SetContextThread      | No         | No thread context manipulation           |
| QueueApcThread        | No         | No APC queuing                           |

The standard NtCreateSection ETW-TI instrumentation does not fire because the
section is created through the KiHpCreatePatchSection kernel path rather than
the NtCreateSection dispatch.

**Uncertain**: The internal `MiCreateSection` call within `KiHpCreatePatchSection`
may trigger `EtwTiLogSectionCreate` if that instrumentation is placed at the Mi
layer rather than the Nt layer. This has not been independently confirmed on
all 26100+ builds. Test on your target build.

### Minifilter IRPs generated

None. This BOF performs no file system operations. No IRP_MJ_CREATE,
IRP_MJ_WRITE, or IRP_MJ_READ callbacks fire.

### Kernel callbacks triggered

| Callback                           | Triggered? | Notes                            |
|------------------------------------|------------|----------------------------------|
| ObRegisterCallbacks (Section)      | Likely     | Section handle returned to user mode; OB_OPERATION_HANDLE_CREATE for Section object type may be observed by EDR kernel drivers |
| PsSetLoadImageNotifyRoutine        | Possible   | Mapping a MEM_IMAGE section may invoke image-load notification callbacks; the notification would reference a region not matching any on-disk module |
| PsSetCreateProcessNotifyRoutine    | No         | No process creation               |
| PsSetCreateThreadNotifyRoutine     | No         | No thread creation                 |
| CmRegisterCallbackEx               | No         | No registry operations             |

### Handle access masks used

| Handle type   | Access mask                                           | Value  |
|---------------|-------------------------------------------------------|--------|
| Section       | SECTION_MAP_READ, SECTION_MAP_WRITE, SECTION_QUERY    | 0x0007 |

No process handles are opened. All operations target the current process via
the NtCurrentProcess pseudo-handle (-1).

### User-mode hook status

- Indirect syscalls: Yes (Hell's Hall + Tartarus Gate)
- Return address spoofing: Yes (spoof.h trampoline targeting ntdll gadget)
- PEB walk resolution: Yes (DJB2 hash, zero string residue)
- DFR symbols: None (verified clean by `make verify`)

### Memory residue

The BOF itself runs on the beacon's heap (MEM_PRIVATE + PAGE_EXECUTE_READ),
which is structurally unavoidable for all BOFs. The staged payload, however,
resides in a MEM_IMAGE region, which is the purpose of this primitive.

After execution, the API function pointer table is zeroed to prevent memory
residue scanning from recovering resolved addresses.

The mapped MEM_IMAGE region persists until explicitly unmapped. While it has
image provenance, its contents will not match any file on disk. Memory
forensics tools that compare mapped image regions against on-disk modules
(disk-to-memory diffing) can identify the anomaly.

### Known detection vectors

- **Image-load notification anomaly**: PsSetLoadImageNotifyRoutine may deliver
  a notification for the mapped section. The image base will not correspond to
  any loaded module in the PEB module list, which is anomalous.
- **Hot-patch ETW provider**: The Microsoft-Windows-Kernel-HotPatch ETW
  provider may log hot-patch management operations. This is not part of ETW-TI
  but could be consumed by EDR products that subscribe to this provider.
- **Disk-to-memory diff**: The MEM_IMAGE region does not map a real file on
  disk. Tools that validate image-backed regions against their on-disk
  counterparts (Moneta, pe-sieve, Hollows Hunter) will flag the mismatch.
- **NtManageHotPatch call frequency**: Hot-patch management calls are rare
  outside Windows Update operations. High-frequency or unexpected calls from
  non-system processes are anomalous.
- **No published Sigma rules** exist for NtManageHotPatch section creation
  abuse as of 2026-12.

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
