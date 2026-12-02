# TI 68k firmware in Ghidra

Choose **TI 68k Calculator Firmware** in the import dialog. The loader in the TI Calculator Plugin recognizes the input by its contents. It accepts full raw ROMs, standalone AMS basecode (.tib), and TI flash update containers (.89u, .9xu, .v2u). The stock big-endian MC68020 language is the closest bundled decoder. It covers the 68000 instructions used here and can also decode later CPU instructions.

For a headless import, substitute an existing project directory and your firmware path.

```sh
analyzeHeadless /path/to/projects TI68k -import /path/to/firmware \
  -loader Ti68kLoader -processor 68000:BE:32:MC68020
```

## Tested firmware

Each version below was imported through Ghidra's ProgramLoader. For each file the test read the entry vector from Ghidra memory and disassembled its destination. For flash models it also checked the ROM-call table. The inventory records the input SHA-256, embedded version and date, mapped address, first instruction, and number of table entries. It keeps distinct dumps with the same version number. [Per-image inventory](ti68k-firmware.tsv)

| Model | Versions imported | Raw ROM base observed |
| --- | --- | --- |
| TI-92 including II | 1.3, 1.4, 1.7, 1.11, 1.12, 2.1 | `200000` or `400000` |
| TI-92 Plus | 1.00, 1.01, 1.05, 2.01, 2.03, 2.04, 2.05, 2.08, 2.09 | `400000` |
| TI-89 | 1.00, 1.05, 2.01, 2.03, 2.04, 2.05, 2.08, 2.09 | `200000` |
| TI-89 Titanium | 3.00, 3.01, 3.10 | `800000` |
| Voyage 200 | 2.07, 2.08, 2.09, 3.10 | `200000` |

The corpus contains 38 raw dumps and 29 distinct update files. All 38 raw SHA-1 hashes match MAME's calculator driver. Twenty-eight update files came from the TI-89 and TI-92 TOSEC firmware sets and preserved TI product and resource CDs. The source column gives an Internet Archive item ID or, for Titanium 3.01, a direct link to the recorded transfer. The build date is the string inside the firmware and can differ from the release or CD date. [MAME driver](https://github.com/mamedev/mame/blob/master/src/mame/ti/ti89.cpp) · [TI-89 TOSEC](https://archive.org/details/Texas_Instruments_TI-89_TOSEC_2012-04-23) · [TI-92 TOSEC](https://archive.org/details/Texas_Instruments_TI-92_TOSEC_2012_04_23) · [TI March 2003 resource CD](https://archive.org/details/TI-Resource-CD-Mar2003)

Titanium 3.01 came from the 163 OS-data messages in the archived UsbSnoop transfer. The transmitted basecode is 1,332,899 bytes and imports directly as a .tib. Its internal date reads 10/07/2004. [Titanium 3.01 transfer](https://github.com/debrouxl/tilp-linkguide/blob/1f7f31ec311481bb6359d79ff402e7ced5c2cfe3/analysis/logs/ti89t/send_flash_os.log)

**Known gaps.** TI-Planet lists 3.01 for Voyage 200, July and August 2.05 builds for the TI-89 and TI-92 Plus, and additional TI-92 mask ROMs. The recovered 2.05 images carry the July date. The checked 2.08 images carry the July 2002 date. Independent coverage of the 2.08 re-release remains open. The TI-92 preservation inventory also identifies 0.5d23, 0.6a19, 0.6a50, 1.0b1, 1.0, 1.2, 1.5, 1.6, 1.8, and two dated 1.10 revisions. These builds remain outside this corpus. The public archive download site returned an HTTP challenge during acquisition. [OS catalog](https://tiplanet.org/forum/archives_list.php?cat=OS+68k) · [TI-92 preservation report](https://tiplanet.org/forum/viewtopic.php?p=281565) · [Datamath release history](https://www.datamath.org/Graphing/TI-92PLUS.htm)

## How the import works

- **Raw dump.** The loader reads the big-endian initial stack pointer and PC at file offsets 0 and 4. The PC supplies the ROM bank. On flash hardware, the pointer at offset `104` leads to the hardware parameter block. Its model ID distinguishes TI-92 Plus (1), TI-89 (3), Voyage 200 (8), and Titanium (9). Start at `RESET_ENTRY` for power-on code or `OS_ENTRY` for AMS startup. For example, the internal and external TI-92 1.11 images start at `200100` and `400100` respectively. Both decode to `move #0x2700,SR`.
- **OS upgrade.** The loader walks length-delimited TIFL records, skips any leading license records, and maps the declared AMS field at ROM base + `12000`. The vector table lies at offset `88` within this field. Start at `OS_ENTRY`. This yields the OS address space with the boot area absent. Ghidra retains the original file bytes, including wrapper and signature data. Recognition checks structure and bounds only. [TiEmu image handling](https://github.com/debrouxl/tiemu/blob/master/tiemu/trunk/src/core/images.c)
- **RAM.** The loader creates uninitialized RAM at zero. It models 128 KiB for the 1 MiB TI-92 dumps and 256 KiB for the other tested configurations. RAM mirrors, reset overlays, and peripheral state require a hardware model for runtime analysis.
- **ROM calls.** On flash models, follow the pointer at OS vector offset `C8` to `AMS_ROM_CALL_TABLE`. The preceding big-endian longword gives the slot count. Ghidra types the entries as pointers because the table can contain both data and callable routines. The TI-92 Plus table grows from 684 slots in 1.00 to 1,543 in 2.09. Titanium and Voyage 200 3.10 each have 1,549 slots. [TiEmu ROM-call table reader](https://github.com/debrouxl/tiemu/blob/master/tiemu/trunk/src/core/ti_sw/romcalls.c)

## What Auto Analyze adds

- **TI 68k Vectors** labels the initial stack pointer, reset vector, exceptions, autovectored interrupts, and software trap slots in the boot and AMS tables. Ghidra disassembles the validated destinations and creates functions there. When a raw dump starts at the AMS reset entry, the pass uses the separate AMS template for handlers. The Voyage 200 and Titanium dumps have copied boot tables with stale values. Diverging copies remain visible as raw longwords.
- **TI 68k AMS ROM Calls** names documented routines in the link, keyboard, display, heap, symbol table, and library code. It labels documented RAM exports such as `ScrRect`, `top_estack`, and `HeapTable`, and names the writable table pointer at `0000C8` as `AMS_ROM_CALL_TABLE_PTR`. Callable names require a unique, aligned destination in the image. [GCC4TI documentation](https://debrouxl.github.io/gcc4ti/httigcc.html) · [AMS slot indices](https://github.com/debrouxl/tiemu/blob/master/tiemu/trunk/misc/romcalls.lst)
- **TI 68k Trap References** adds a read reference from each decoded `trap #n` to `RAM_TRAP_n_VECTOR`. The vector slot is writable and can change at runtime. The `BOOT_TRAP_n_VECTOR` and `OS_TRAP_n_VECTOR` labels identify the firmware's initial values. [GCC4TI interrupt vectors](https://debrouxl.github.io/gcc4ti/intr.html)

- **TI 68k AMS Call Sites** follows a bounded, single-path register lookup from
  `0000C8` through the validated table to the calling instruction. **TI 68k AMS
  Signatures** gives selected heap, display, and symbol-table exports their
  documented argument locations and types. **TI 68k Line-F Calls** recognizes
  reached Line-F words when the firmware's verified handler supports that range.
  Such words appear as data with call references, and analysis resumes after the
  word. The pass skips slots that consume extra inline operands and words already
  assigned to a listing code unit. [GCC4TI jump table](https://debrouxl.github.io/gcc4ti/default.html) · [Line-F call support](https://debrouxl.github.io/gcc4ti/httigcc.html#USE_FLINE_ROM_CALLS)

The loader and vector pass map the common system, keyboard, LCD, and timer registers as volatile memory alongside D-BUS. The `700000` bank applies to HW2 or later raw dumps and to updates that can target that hardware. Titanium also maps the `710000` bank with named RTC registers. The memory map uses canonical addresses. [TiEmu I/O implementations](https://github.com/debrouxl/tiemu/blob/master/tiemu/trunk/src/core/ti_hw/ports.c)

For programs imported before these passes were added, rerun Auto Analyze with the TI 68k analyzers enabled. The vector pass can also recover a reset entry covered by an undefined data placeholder from earlier analysis.

### Representative raw ROM analysis

The original plugin found functions at four populated vector slots per representative ROM. The updated analysis found functions at all 35 populated slots in the active firmware table for each model. A slot can share a function with another slot. The separate boot reset function is also recovered in the TI-89 and TI-92 Plus dumps.

| ROM | Reset entry | AMS entry | Populated slots with functions | Trap references |
| --- | --- | --- | --- | --- |
| TI-89 2.09 | `20011E` | `212188` | 4 → 35 | 25 |
| TI-92 1.11 | `200100` | n/a | 4 → 35 | 14 |
| TI-92 Plus 2.09 | `400132` | `412188` | 4 → 35 | 25 |
| Voyage 200 3.10 | `212188` | `212188` | 4 → 35 | 26 |
| TI-89 Titanium 3.10 | `812188` | `812188` | 4 → 35 | 28 |

## Tracing the link ports

The loader maps four volatile byte registers beginning at `60000C`. From `DBUS_IRQ4` follow the references to `DBUS_CONTROL` and `DBUS_DATA`. On a full flash dump the loader takes IRQ4 from the OS vector template. The original TI-92 has no AMS table, so the loader recognizes its screenshot comparison and checks that the equality branch leads to a reply sending an ACK and 3,840 bytes of DATA. Use `DBUS_SCREEN_COMPARE` and `DBUS_SCREEN_REPLY` on the seven tested mask ROMs.

On flash models the loader names published link routines through the OS table, including `OSCheckSilentLink`, `OSLinkCmd`, and `LIO_SendData`. Slots which share a target or point outside the imported image keep their table representation. On Titanium the matched device, configuration, interface, both bulk endpoint descriptors and OTG descriptor are named in ROM. The descriptor matcher checks the contiguous layout seen on 3.00, 3.01 and 3.10. [AMS ROM calls](https://github.com/debrouxl/tiemu/blob/master/tiemu/trunk/misc/romcalls.lst) · [D-BUS hardware](https://debrouxl.github.io/tilp-linkguide/dbus.html)

To repeat the import checks and full auto-analysis of the five representative raw ROMs, set the firmware directory and run from the Ghidra source root with a display or Xvfb available. The full analysis test prints each available representative image’s function, vector, and trap-reference counts.

```sh
TI_68K_FIRMWARE=/path/to/firmware-directory \
  ./gradlew :TiCalculatorPlugin:integrationTest --tests '*Ti68kLoaderTest'
```
