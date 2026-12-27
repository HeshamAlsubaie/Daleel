# Daleel reference

The full details of every page, option, file type and module. New to Daleel? Start with the [user guide](GUIDE.md).

## Contents
- [The graphical app](#the-graphical-app)
  - [Playbooks](#playbooks)
  - [Collect](#collect)
  - [Reading disk images directly](#reading-disk-images-directly)
  - [AD1 images](#ad1-images)
  - [Copies of the original files (Raw_Files)](#copies-of-the-original-files-raw_files)
  - [Results and Timeline](#results-and-timeline)
  - [Leads](#leads)
  - [Detection (Sigma and YARA)](#detection-sigma-and-yara)
  - [Indicators](#indicators)
  - [Compare](#compare)
  - [Machines (several computers in one case)](#machines-several-computers-in-one-case)
  - [Report](#report)
  - [USB kit (collecting on site)](#usb-kit-collecting-on-site)
  - [Files the app adds to the results folder](#files-the-app-adds-to-the-results-folder)
- [The console (Daleel.exe)](#the-console-daleelexe)
  - [After a collection](#after-a-collection)
  - [Loading registry hives (Full or Minimal)](#loading-registry-hives-full-or-minimal)
  - [Image mode](#image-mode)
  - [Exported files (option 3)](#exported-files-option-3)
  - [If Windows blocks the exe (Smart App Control)](#if-windows-blocks-the-exe-smart-app-control)
- [Command line](#command-line)
- [Modules](#modules)
- [Build](#build)
- [Before you distribute it](#before-you-distribute-it)

## The graphical app

### Playbooks
| Playbook | Focus |
|---|---|
| Quick triage | First look at any computer |
| Ransomware | Execution, disabled protection, file changes (includes MFT and UsnJrnl) |
| USB / data theft | Connected devices and opened files |
| Remote access | RDP, AnyDesk, TeamViewer |
| Persistence hunt | What survives a restart |
| Everything | All modules, slowest |

### Collect
- **In stages:** volatile data first, then artifacts, then MFT and UsnJrnl. Each stage is saved before the next one starts.
- **Ready check:** blocks a run that cannot work or is unsafe, such as an output folder inside the evidence.
- **Stopping:** `Stop after this stage` or `Stop now`. Finished stages are kept, and temporary files and loaded registry hives are cleaned up.
- **Commands:** the Daleel commands are shown before the run. `Copy commands` copies them.
- **Event limit:** you are warned when a log may have reached the limit (5,000 by default), so older events may be missing.

### Reading disk images directly
Choose `Image or triage folder`, then the image file. It does not need to be mounted.

| Input | How it is read |
|---|---|
| `.E01` (with `.E02`, `.E03` ...), `.dd`, `.raw`, `.img`, `.001` (with `.002` ...) | Directly by the app, read-only |
| `.ad1` (with `.ad2`, `.ad3` ...) | Directly by the app, read-only (see [AD1 images](#ad1-images)) |
| `.vhd` / `.vhdx` | Mounted read-only by Windows during the run |
| Drive letter of a mounted image, such as `F:\` | Directly |
| KAPE or triage folder that contains `Windows\System32\config` | Directly |
| `.Ex01`, `.vmdk`, `.aff4` and others | Mount it first with Arsenal Image Mounter or FTK Imager, read-only, then enter the drive letter |

- **What happens:** the app finds the Windows partition, copies the files the chosen modules need to `Raw_Files`, and runs the parsers on those copies. The image itself is only read.
- **Paths:** during the run, `Raw_Files` gets a temporary drive letter. A result path such as `Y:\C\Windows\...` means `C:\Windows\...` on the examined computer. `run_record.txt` names the letter.
- **Image hash:** `Check the image hash first` reads the whole image and compares it with the MD5 and SHA-1 stored in the E01. If they differ, nothing is collected. A raw image has no stored hash, so its SHA-256 is recorded instead.
- **Program files:** programs used by services, startup entries and scheduled tasks are copied too, so services have a signature and SHA-256. They may be malware, so do not open them. Antivirus on your computer may remove some. Programs named in the registry but not in the image are listed in `raw_files.csv` as "Not found".
- **Windows' own files** are often signed through a catalog instead of inside the file, so they can show as `NotSigned` when read from an image.
- **Not supported:** BitLocker partitions that are still locked, encrypted (EFS) files, and disks other than NTFS.
- **Several Windows installations:** only the first one is examined, and the log says so.

### AD1 images
An AD1 is a container of selected files made by FTK Imager, not a full disk. Keep all its parts in one folder and choose the `.ad1` file.

| The AD1 holds | Choose |
|---|---|
| A Windows drive, or at least `Windows\System32\config\SYSTEM` in its original folders | `Image or triage folder` |
| Only some files or folders, such as Prefetch or one user's folder | `Exported files` |

- **Hashes:** every copied file is checked against the MD5 and SHA-1 stored in the AD1. A file that does not match is not saved, and `raw_files.csv` gives the reason.
- **Missing data:** an artifact with no rows may simply not have been added when the image was made.
- **Exported files:** programs, media and documents are left in the image and listed as `Skipped`.
- **Times:** read as UTC. AD1 stores accessed, modified and one more time, shown as created. That third time can instead be the time the file record last changed, so confirm it before you rely on it.
- **Not supported:** encrypted AD1 images.

### Copies of the original files (Raw_Files)
For a live computer, turn on `Also keep copies of the original files`. For an image read directly, the copies are always made.

- **Layout:** the copies keep their original paths (`Raw_Files\C\Windows\...`), so the folder can be examined again as a triage folder.
- **New Teams** databases are saved in a short folder, `Users\<name>\_Teams`, because the original path is often too long for Windows. `raw_files.csv` shows the true path.
- **Mail stores** (`.ost`, `.pst`) larger than 1 GB are listed in `raw_files.csv` but not copied.
- **Record:** `raw_files.csv` lists the original path, times, method and SHA-256 of every file, and the reason for each file that was not copied.
- **`$MFT` and `$UsnJrnl`:** included when their modules are chosen. They are read straight from the volume. The journal is saved as `C\$Extend\$J` without its empty beginning, and the record says how many bytes were left out.
- **Locked files on a live computer,** such as registry hives, are copied with `esentutl /vss`, as the core does. This needs Windows 10 or later. Each file gets its own snapshot, so a hive and its log files can differ slightly.
- **Not included:** the contents of deleted files (`$R`), and files stored only in the cloud.

### Results and Timeline
- **Results:** artifacts are grouped by question, such as "What was executed?". `Search all artifacts` searches all of them except the timeline, which has its own search. Ready-made searches are included.
- **Find everywhere:** shows the same file, user or IP address in every artifact.
- **Timeline:** select a bar in the activity chart to zoom in, and filter by period, source and text. `Timeline: 5 minutes around` shows what happened just before and after an event.
- **Bookmarks:** select the star beside a row or press `Ctrl+B`, then write a note.
- **Disguised names:** hidden characters that make an `.exe` look like a `.jpg` are shown, such as `[U+202E]`.

Very large results are shown only in part, and the app tells you when that happens.

### Leads
33 fixed rules look for things such as a service that runs from Temp, encoded PowerShell, deleted backups, or many failed logons from one address. They work offline.

Each lead shows why it was raised, what to check next and the rows behind it. `Accept` or `Dismiss` it with a reason. `Rules checked` lists the rules that could not run because their data is missing.

Leads show the matching **MITRE ATT&CK** technique when there is a clear one. The report lists the techniques of the leads you accepted. The numbers follow ATT&CK version 20.2, where some older ones changed: clearing event logs, for example, was `T1070.001` and is now `T1685.005`.

**A lead is not proof, and having no leads does not mean the computer is clean.**

### Detection (Sigma and YARA)
Uses rules written by the security community. Daleel does not include any rules, and it never downloads anything. You add them once:

| | Put this | In this folder, beside `DaleelGUI.exe` |
|---|---|---|
| Sigma | The extracted rule package from the [SigmaHQ releases](https://github.com/SigmaHQ/sigma/releases). `sigma_core.zip` is a good start, with fewer false alarms | `Rules\Sigma` |
| YARA | `yara64.exe` from the [YARA releases](https://github.com/VirusTotal/yara/releases), and your own `.yar` files | `Rules\Yara` |

You can also keep them elsewhere and choose the folder with `Rules folder...`.

**Sigma** looks for known attack patterns in event logs. Select `Check event logs`.
- **Best result:** collect EventLogs with `Also keep copies of the original files`, or read an image. Daleel then checks every event with all its fields. You can also choose a folder of `.evtx` files with `Log folder...`.
- **Event table only:** without the original logs, Daleel checks `EventLogs.csv`. It holds only part of the events and fields, so many rules cannot be decided. The run details count and list them.
- **Rules not used:** rules that count events over time, need values from your own network or use a log Windows does not have are listed with the reason. Rules for other systems are only counted.
- Many rules need Sysmon or process auditing, which are off by default in Windows.

**YARA** looks for patterns inside files. Select `Scan files` to scan `Raw_Files`, or choose another folder with `Scan folder...`.
- A rule file that YARA cannot use is listed with the reason, and the others still run. Rules that need outside values such as `filename`, and compiled rules, are not supported.
- Files larger than 200 MB are not scanned.

Each rule that matches becomes a lead, so you can accept or dismiss it. Running the check again replaces the earlier matches but keeps your decisions if the matches are the same. `Sigma run details` and `YARA run details` show what was checked, with which rules and what was not.

**A match is not proof.** Rules also match normal activity, and no match does not mean the computer is clean.

### Indicators
Checks the open collection against your own list of known bad items. Nothing is looked up online or sent anywhere.

1. Paste the list, one item per line, or select `Load list...` for a `.txt` or `.csv` file.
2. Select `Check`.

| Type | Matches |
|---|---|
| SHA-1, SHA-256 | Exact hash. Daleel records SHA-1 in Amcache, and SHA-256 in Services and Processes |
| IPv4, IPv6 | The whole address, with or without a port |
| Domain | The domain and its subdomains |
| URL | The address and everything below it |
| File name | The exact name in any folder |
| Path | The file or folder, on any drive letter |

- Defanged forms such as `hxxp://` and `evil[.]com` are understood. In a table, every cell is tried.
- Write `file:` or `domain:` in front of an item when it could be either, such as `domain:update.zip`.
- Address ranges and wildcards are not supported. Lines that could not be used are listed.
- MD5 hashes are accepted but cannot be expected to match, because Daleel does not record MD5.
- Prefetch keeps only the first 29 characters of a program name, so longer names do not match there.
- The list is saved with the collection and the results are added to the report.

### Compare
Compares the open collection with another one:
- **A clean computer:** shows what is unusual here.
- **An earlier collection of the same computer:** shows what changed.
- **Another affected computer:** choose `Same in both` to see what they share.

It covers 20 artifacts, including services, scheduled tasks, autoruns, Prefetch, Amcache and USB devices. Times are not compared, and the same program in two users' folders counts as one item. An artifact that is missing on one side is reported as not compared, not as a difference. `Save as CSV` writes `analyst_compare_<time>.csv`.

**A difference is not proof of an attack.** Windows keeps only part of its history, and versions differ between computers.

### Machines (several computers in one case)
Collect each computer first, then bring the results folders together:
1. On **Machines**, select `Add folder...` and choose one results folder, or a folder that holds many (up to three levels deep). `Add all from the output folder` adds everything already collected.
2. Choose a view.

| View | Shows |
|---|---|
| Computers | Every collection with its computer name, time, system and row count. `Open collection` opens it in Results |
| Search | One search across every artifact on every computer |
| Timeline | One timeline for all computers, with a period and a text filter |
| Indicators | The list on the Indicators page, checked on every computer |
| Leads | Which leads each computer has, and how many computers share them |
| Case report | Creates one report for all computers in the case |
| Rare and shared items | How many computers have each service, autorun, task, program and so on. `On one computer only` is a quick way to find what stands out |

- **From any row:** `Timeline: 5 minutes around` and `Find everywhere` cover all computers. `Open source row` opens that computer's collection, where you can bookmark the row.
- **Clocks:** times come from each computer's own clock. Check for differences before you rely on the order of events between computers.
- **Several collections of one computer** count as one computer in Leads and in Rare and shared items.
- **Case file:** the list is kept in `daleel_case.csv` in the output folder. `Open case...` opens another one. If the collections are inside the case folder, you can move the whole folder. Removing a collection from the case does not delete its files.
- **Tables:** `Save as CSV` saves the table that is shown.

**Case report.** Open each collection and review its leads first, because the case report describes only bookmarks and accepted leads. Then choose the `Case report` view, fill in the case details and select `Create case report`. It is one HTML file in the case folder with:
- the computers, and any collection that could not be used
- key events: bookmarks and accepted leads of all computers in one table, by time
- each accepted lead with the computers it was accepted on, the examiner's reasons and the MITRE ATT&CK techniques
- the list on the Indicators page, checked on every computer
- the limits: leads not reviewed, rules not checked, and problems, for each computer
- the hash check of every collection

Clock differences between computers are not corrected. For leads with many rows, the report shows the first 10 rows of each computer. The commands that were run are in the report of each single collection and in its `run_record.txt`.

### Report
One HTML file with the case details, your summary, bookmarks with notes, accepted leads, the indicator check, the limits of the examination and the commands that were run. It also compares the result files with the SHA-256 values saved at collection time and names any file that changed. Every report is a new file with its own hash file.

Check the report before you share it. It can contain user names, file paths and the Windows account that accepted the leads.

### USB kit (collecting on site)
Makes a checked copy of Daleel on a USB drive, ready to run on the computer you examine.

1. On your own computer, choose the playbook and options on **Collect**, then select `Make USB kit...` and choose the drive.
2. Write down the SHA-256 of `daleel_kit.txt` that the app shows.
3. On site, open `Daleel_USB\DaleelGUI.exe` from the drive. It starts with the choices you made.

- **Contents:** both programs, the script, the user guide and your Sigma and YARA rules, with a SHA-256 list.
- **Check at start:** the kit compares its files with the list and warns if one was changed, is missing or does not belong. The result is saved in `run_record.txt`. This finds accidents and simple changes, but a program cannot prove that it was not changed itself. For that, compare the SHA-256 you wrote down on a computer you trust.
- **Examined disk:** results and Daleel's temporary files go to the USB drive. Windows still records that the drive was connected and the program was run.
- **Drive:** use NTFS or exFAT. FAT32 cannot hold files of 4 GB or more. Keep the drive connected until the run is finished.
- **Making the kit again** on the same drive updates the tools and keeps `Daleel_Output`. A `Daleel_USB` folder with other content is never touched.

### Files the app adds to the results folder
| File | Content |
|---|---|
| `1_Volatile` / `2_Artifacts` / `3_FileSystem` | Results of each stage (`1_Files` for exported files) |
| `Raw_Files` | Copies of the original files and `raw_files.csv` |
| `run_record.txt` / `run_log.txt` | Record of the collection, the image and the commands |
| `run_hashes_sha256.txt` | Hashes of the result files |
| `Sigma` / `YARA` | Rule matches, and a text file with the details of the run |
| `analyst_bookmarks.csv` / `analyst_leads.csv` / `analyst_report.csv` / `analyst_indicators.txt` | Your work: bookmarks, decisions, report details, indicator list |
| `analyst_compare_<time>.csv` | Saved comparisons |
| `daleel_case.csv` / `case_<view>_<time>.csv` | In the case folder: the list of computers, and saved tables from Machines |
| `Daleel_Report_<time>.html` | The report, with a `.sha256.txt` file |
| `analyst_case_report.csv` / `Daleel_Case_Report_<time>.html` | In the case folder: the case details and the case report, with a `.sha256.txt` file and the indicator list that was used |

Your work is kept in separate `analyst_*` files. The collected result files are never changed.

## The console (Daleel.exe)

Double-click `Daleel.exe` and accept the Administrator prompt. The menu appears:

```
[1] Collect from THIS machine (Live)
[2] Collect from an IMAGE (mounted drive, VHD/VHDX, or KAPE/triage folder)
[3] Parse exported artifact file(s) (FTK export: .pf, .evtx, hives, .lnk ...)
[4] Open previous results (viewer)
[5] List modules
```

Results are saved in `Daleel_Output` beside the program.

### After a collection
```
  [1] Save CSV
  [2] Search / view here in PowerShell
```
- **Save CSV:** a single artifact is saved under its own name (`Daleel_Output\Prefetch.csv`). Several artifacts are saved in one folder with `00_Timeline.csv` and `hashes_sha256.csv`.
- **Search:** type text to see the matching rows. Enter without text shows every row, and `#3` shows row 3 in full.

CSV files use the column separator from the Windows regional settings, so they open correctly in Excel.

### Loading registry hives (Full or Minimal)
When you choose specific modules, the tool asks:
- **Full** (default): loads every hive, so user names and the computer name are correct.
- **Minimal:** loads only what the chosen modules need. It is faster, but users can appear as SIDs and the computer name as `IMAGE`.

On the command line: `-MinimalHives`

### Image mode
| Input | Method |
|---|---|
| Drive letter of a mounted image, such as `F:\` | Directly |
| `.vhd` / `.vhdx` | Mounted read-only automatically |
| KAPE or triage folder with `Windows\System32\config` | Directly (also finds a `C` folder inside it) |
| `.E01` / `.ad1` / `.dd` / `.raw` | Use `DaleelGUI.exe`, or mount it first and enter the drive letter |

Hives are copied to a Temp folder before `reg load`, so the image is not changed.

### Exported files (option 3)
You can let the tool do everything (options 1 and 2), or export what you want yourself and give it to the tool here. **Every artifact supported in live and image mode is accepted as a file,** except volatile data (processes, connections, DNS and ARP), which is not stored in files.

You can give it:
- one file, a whole folder with its subfolders, or **several paths at once**: drag them into the window or separate them with `|`
- on the command line: `-FilePath "D:\case\SAM","D:\case\SYSTEM","D:\case\Users"`

Each file type is detected from its content, not only its name. Files that were not recognised are listed. Hives given together, such as SYSTEM and NTUSER, are linked, so user names and the time zone are filled in.

| File | Produces |
|---|---|
| `*.pf` | Prefetch |
| `ActivitiesCache.db` (+ `-wal`) | WindowsTimeline |
| `https_teams.*.indexeddb.leveldb` folder | Teams |
| `.ost` / `.pst`, `Content.Outlook` folder | Outlook (file details only, not the mail) |
| `*_StartupInfo*.xml` | StartupInfo |
| `*.evtx` | EventLogs (key events only, or every event) |
| `*.lnk` | LNKFiles |
| `*.automaticDestinations-ms` / `*.customDestinations-ms` | JumpLists |
| `$MFT` | MFT |
| `RecentFileCache.bcf` | Amcache (Windows 7) |
| `$J` / `$UsnJrnl%3A$J` / any name with UsnJrnl | UsnJrnl (full paths when `$MFT` is beside it or in the folder above) |
| `History` / `places.sqlite` (+ `-wal`) | BrowserHistory |
| `SRUDB.dat` | SRUM |
| `thumbcache_*.db` | Thumbcache |
| `PcaAppLaunchDic.txt` / `PcaGeneralDb*.txt` | PCA |
| `MPLog-*.log` | DefenderLogs |
| `setupapi.dev*.log` | SetupAPI |
| `connection_trace.txt` / `ad*.trace` / TeamViewer logs | RemoteAccess |
| `*.rdp` | RDPClient |
| Notepad `TabState\*.bin` | NotepadTabs |
| UsrClass.dat / SAM | ShellBags / SAM |
| SECURITY | AuditPolicy (which events were being recorded) + RawRegistry |
| Any other hive (DEFAULT, COMPONENTS ...) | RawRegistry: every key and value with its last write time |
| `$I*` | RecycleBin |
| `ConsoleHost_history.txt` | PSHistory |
| Task files (XML) | ScheduledTasks |
| SYSTEM | SystemInfo, ShimCache, BAM/DAM, Services, USBDevices, NetInterfaces |
| SOFTWARE | SystemInfo, Users, NetworkProfiles, Autoruns, InstalledSoftware, RADAR |
| NTUSER.DAT | UserAssist, UserMRU, RecentFiles, Autoruns, InstalledSoftware |
| Amcache.hve | Amcache |

After parsing you can browse the results without saving, save them as CSV, or both. When browsing, `[w] Save all as CSV` saves them later.

### If Windows blocks the exe (Smart App Control)
These steps start the console version. If `DaleelGUI.exe` is blocked, build it on your own computer (see [Build](#build)).

1. In the tool's folder: `Get-ChildItem -Recurse | Unblock-File`
2. Double-click `Daleel.cmd`, or run `powershell -ExecutionPolicy Bypass -File .\Daleel.ps1`
3. The script offers to restart itself as Administrator. Accept.

## Command line
```powershell
Daleel.exe -Mode Live -NoView -Zip
Daleel.exe -Mode Image -ImagePath F:\ -Modules Prefetch,Amcache,EventLogs
Daleel.exe -Mode Live -Days 7 -NoHash
Daleel.exe -Mode Image -ImagePath F:\ -Modules Prefetch -MinimalHives
Daleel.exe -View -Path .\Daleel_Output\Daleel_Image_PC01_20261017_101500
Daleel.exe -ListModules
Daleel.exe -Mode File -FilePath D:\FTK_Export\Prefetch -Action Csv
Daleel.exe -Mode File -FilePath D:\FTK_Export\Security.evtx -Action View -AllEvents
```
- `-Action`: `Csv` or `View`.
- `-AllEvents`: reads every event in evtx files, not only the key ones.
- `-Days`: event period (default: 30 days for live, everything for images).
- `-MaxEvents`: event limit for each log (5,000).

## Modules
All modules work on live computers and images, except the volatile ones in the last row.

| Module | Content |
|---|---|
| SystemInfo | System, installation date, time zone, last shutdown |
| Users | Profiles, logon and logoff times |
| Prefetch | Run count, last 8 run times, path, and every file the program loaded in `FilesReferenced` (reads the compressed MAM format) |
| ShimCache | AppCompatCache for Windows 7, 8, 8.1, 10, 11 and Server 2008 R2 / 2012 |
| Amcache | Programs with SHA-1, new and old formats, and RecentFileCache.bcf for Windows 7 |
| BAM/DAM | Last execution of each program per user. The Source column separates BAM from DAM |
| RADAR | Programs Windows examined for high memory use, with the last time (SOFTWARE hive) |
| UserAssist | GUI programs, run count, last run |
| UserMRU | RunMRU (Win+R), TypedPaths, Explorer searches |
| LNKFiles | Shortcuts: target path and times, drive type, serial and name, original computer name, MAC address |
| RecentFiles | RecentDocs, OpenSaveMRU, LastVisitedMRU, Office file and place MRU |
| JumpLists | Files opened by each program, last use, pinned or not, full LNK details |
| ShellBags | Folders the user opened, including deleted, USB and network folders |
| PCA | Windows 11: program launches with time |
| DefenderLogs | Defender MPLog: threats, exclusions, protection changes, process activity |
| RDPClient | Outgoing RDP: computers, user names, .rdp files, bitmap cache |
| MountPoints | Which user connected which USB device or network share |
| SetupAPI | First installation of each USB device (local time and UTC) |
| RemoteAccess | AnyDesk, TeamViewer, ScreenConnect: incoming and outgoing connections, IP addresses |
| SAM | Local accounts: creation, last logon, logon count, failed attempts |
| NotepadTabs | Windows 11 Notepad: unsaved text and open files |
| MFT | Every file with its SI and FN times, deleted files, and hints of changed timestamps |
| UsnJrnl | History of created, deleted and renamed files with full paths |
| BrowserHistory | Chrome, Edge, Brave, Opera, Firefox: visits and downloads (including the WAL file) |
| WindowsTimeline | Windows Timeline: programs, files and pages used, how long each was active, clipboard text if it was kept |
| Teams | Microsoft Teams, classic and new: messages, calls, meetings, contacts |
| Outlook | Accounts, mail stores (OST/PST), attachments that were opened, folder home pages. Mail content is not read |
| SRUM | Network and resource use of each program for the last 30-60 days **(experimental)** |
| Thumbcache | Extracts cached thumbnails of pictures the user viewed |
| RecycleBin | Deleted files (`$I`) |
| PSHistory | PowerShell command history |
| Autoruns | Run keys, Startup folders, IFEO, Winlogon, WMI |
| StartupInfo | Programs started in about the first 90 seconds after sign-in: command line, parent, start time (up to 5 files per user) |
| Services | Services with signature and SHA-256 |
| ScheduledTasks | Scheduled tasks from their XML files |
| USBDevices | USB devices: first and last connection, last drive letter |
| NetworkProfiles | Networks the computer joined, with the gateway MAC address |
| NetInterfaces | IP, DNS and DHCP settings |
| InstalledSoftware | Installed programs |
| EventLogs | Logons, services, PowerShell, RDP, Defender, Sysmon, cleared logs, file sharing (5140/5145), WinRM, WMI, BITS, firewall. **AuditPolicy** is added automatically and shows which events were not being recorded |
| Processes / Network / DnsCache / ArpCache | Volatile data (live only) |

Notes:
- **FilesReferenced** shows what a program loaded, such as `REPORT.PY` under `PYTHON.EXE`. Windows records only files used in about the first 10 seconds of a run. Libraries are listed last, because Excel shows only the first 32,767 characters of a cell.
- **RADAR** shows that a program was running at that time and using a lot of memory. Browsers, games and virtual machines also cause it, so it is not a sign of malware by itself. It stores the program name without its folder.
- **Teams** shows only what is stored on the computer, not the full history. `State` = `Removed` means that no current copy of the message is left in the database. The user may have deleted it, or Teams may have cleaned it up. Very large records in the separate `.blob` folder are not read; the log says how many.
- **WindowsTimeline** can be empty on newer Windows versions, or when activity history is turned off.
- **Outlook** attachments that were opened stay on disk only until Outlook or the user cleans them up. An empty list does not mean that none were opened.
- **Privacy:** Teams messages and clipboard text can be private. Collect them only when your case allows it.
- **StartupInfo** lists everything that started after sign-in, including programs the user opened. Check Autoruns, Services and ScheduledTasks to see what started a program.
- **MFT and UsnJrnl** are large (hundreds of thousands of rows). They are left out of `00_Timeline.csv` so they do not flood it.
- **Thumbcache** saves the pictures in a `Thumbcache_<time>` folder.
- **SRUM** uses the esent.dll that comes with Windows. A database that was not closed properly is repaired on a copy (`esentutl /r`). The original is not changed.
- **Extra output:** `00_Timeline.csv` (all events in order), `00_Summary.csv`, `hashes_sha256.csv`, `daleel.log`.
- All times are **UTC** unless a column name contains `Local`.

## Build
On Windows 10 or 11, in the tool's folder:
```powershell
powershell -ExecutionPolicy Bypass -File .\build\Build.ps1      # Daleel.exe
powershell -ExecutionPolicy Bypass -File .\gui\BuildGui.ps1     # DaleelGUI.exe
```
Both use the csc.exe that comes with .NET Framework and embed the script in the program. If you change `Daleel.ps1`, build both again.

## Before you distribute it
- `Daleel.exe` and `DaleelGUI.exe` are not signed, so Defender or SmartScreen may warn about them. To sign them, get a code signing certificate, then build both programs and run:
  ```powershell
  powershell -ExecutionPolicy Bypass -File .\build\Sign.ps1
  ```
  If you have several certificates, add `-Thumbprint` and the one to use. The script uses the certificate in the Windows certificate store or on your token, adds a time stamp and checks the result. The time stamp needs an internet connection and sends only a hash. Sign before you make the zip or USB kits, because building again removes the signature. A new certificate may still cause SmartScreen warnings until the program is known.
- A live collection leaves traces of the tool itself (Prefetch entries for powershell and Daleel). This is normal for any live response tool.
- ShimCache: a file being listed does not always mean it was executed.
