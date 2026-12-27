<p align="center"><img src="assets/daleel-logo.png" alt="Daleel" width="640"></p>

# Daleel

Daleel is a Windows forensics tool. It collects the traces Windows keeps about what happened on a computer, such as programs that were run, USB devices, sign-ins, browser history and event logs. It then helps you search them, spot suspicious activity and write a report.

- Works on **a running computer**, a **disk image**, a **triage folder** or **single exported files**
- Runs offline on Windows 10 and 11, with nothing to install
- Saves everything as CSV files, with one combined timeline in UTC

> **Beta:** Daleel is new. The authors have tested it on Windows, but not on every version or kind of evidence. Confirm important findings with a second tool. Your feedback is welcome: [open an issue](https://github.com/HeshamAlsubaie/Daleel/issues) and tell us what worked and what did not.

## See it in action
<p align="center"><a href="docs/images/leads.png"><img src="docs/images/leads.png" alt="Daleel, Leads" width="900"></a><br><b>Leads:</b> what Daleel found suspicious, why, and what to check next</p>

<table>
  <tr>
    <td width="50%" valign="top"><a href="docs/images/collect.png"><img src="docs/images/collect.png" alt="Daleel, Collect"></a><br><b>Collect</b><br>Choose a source and a playbook, check that everything is ready, and run</td>
    <td width="50%" valign="top"><a href="docs/images/results.png"><img src="docs/images/results.png" alt="Daleel, Results"></a><br><b>Results</b><br>Read and search every artifact, grouped by the question it answers</td>
  </tr>
  <tr>
    <td width="50%" valign="top"><a href="docs/images/timeline.png"><img src="docs/images/timeline.png" alt="Daleel, Timeline"></a><br><b>Timeline</b><br>See all events in order, and zoom in on busy periods</td>
    <td width="50%" valign="top"><a href="docs/images/detection.png"><img src="docs/images/detection.png" alt="Daleel, Detection"></a><br><b>Detection</b><br>Check event logs with Sigma rules and files with YARA rules</td>
  </tr>
  <tr>
    <td width="50%" valign="top"><a href="docs/images/indicators.png"><img src="docs/images/indicators.png" alt="Daleel, Indicators"></a><br><b>Indicators</b><br>Look for known bad hashes, addresses, domains and file names</td>
    <td width="50%" valign="top"><a href="docs/images/machines.png"><img src="docs/images/machines.png" alt="Daleel, Machines"></a><br><b>Machines</b><br>Search several computers at once as one case</td>
  </tr>
  <tr>
    <td width="50%" valign="top"><a href="docs/images/report.png"><img src="docs/images/report.png" alt="Daleel, Report"></a><br><b>Report</b><br>Turn your findings into an HTML report</td>
    <td width="50%" valign="top"><a href="docs/images/usb-kit.png"><img src="docs/images/usb-kit.png" alt="Daleel, USB kit"></a><br><b>USB kit</b><br>Take Daleel with you, with a check of its own files at the start</td>
  </tr>
</table>

Select a picture to see it in full size. All pictures show sample data.

## Contents
- [See it in action](#see-it-in-action)
- [Your first collection](#your-first-collection)
- [Which playbook should I choose?](#which-playbook-should-i-choose)
- [What each page does](#what-each-page-does)
- [Words you will see](#words-you-will-see)
- [Common questions](#common-questions)
- [Before you rely on the results](#before-you-rely-on-the-results)
- [Command line](#command-line)
- [Build it yourself](#build-it-yourself)
- [More help](#more-help)
- [Authors](#authors)
- [License](#license)

## Your first collection
Try this on your own computer or a test computer. **Quick triage** is the shortest way to see how Daleel works.

1. **Download.** On this page, select **Code**, then **Download ZIP**. Before you extract it, right-click the ZIP, choose **Properties**, tick **Unblock** if it is there and select **OK**. Then extract it.
2. **Start.** Double-click `DaleelGUI.exe` and accept the Administrator prompt. If SmartScreen shows a warning, see [Common questions](#common-questions).
3. **Collect.** On the **Collect** page, keep **This machine** and **Quick triage** selected. Read the **Ready check**, then select **Run collection**.
4. **Look.** Select **Open results** when it finishes. Choose an artifact on the left, and select a row to see all of its details.
5. **Check the leads.** Open **Leads** to see what Daleel found suspicious and why. Accept or dismiss each one.
6. **Report.** Open **Report**, fill in the details and select **Create report**.

Results are saved in a `Daleel_Output` folder beside the program. In a real case, save them to an external drive instead, because writing to the examined disk can overwrite deleted data.

**Next:** the [user guide](docs/GUIDE.md) explains every page with pictures.

## Which playbook should I choose?
A playbook is a ready-made choice of what to collect.

| Your question | Playbook |
|---|---|
| I am not sure what happened | **Quick triage** |
| Were files encrypted, or was protection turned off? | **Ransomware** |
| Was data copied to a USB device? | **USB / data theft** |
| Did someone connect from outside? | **Remote access** |
| Is something starting again after every restart? | **Persistence hunt** |
| I need as much as possible, and time does not matter | **Everything** |

You can also select **Choose modules** and pick single items.

## What each page does

| Page | Use it to |
|---|---|
| **Collect** | Choose the source and playbook, and run the collection. You can also make a USB kit here to use on site |
| **Results** | Read and search everything that was collected |
| **Timeline** | See events in order, and what happened just before and after a certain moment |
| **Leads** | Review suspicious items found by 33 built-in rules, with the reason and what to check next |
| **Detection** | Check event logs with Sigma rules and files with YARA rules. You add the rules yourself |
| **Indicators** | Check your own list of bad hashes, IP addresses, domains or file names |
| **Compare** | See what differs between two collections, such as before and after |
| **Machines** | Work with several computers as one case, and make one report for all of them |
| **Bookmarks** | See the rows you marked as important, with your notes |
| **Report** | Create an HTML report with your bookmarks, accepted leads and conclusions |

You do not need all of them. For most cases, **Collect**, **Results**, **Leads** and **Report** are enough to begin with.

## Words you will see

| Word | Meaning |
|---|---|
| Artifact | A trace that Windows or a program leaves behind, such as a Prefetch file |
| Prefetch, Amcache, BAM | Records that help show which programs were run or were present |
| Registry hive | A file that holds Windows settings and much of its history |
| MFT, UsnJrnl | The list of all files on a disk, and the log of recent file changes |
| Persistence | A way for a program to start again by itself after a restart |
| Lead | Something worth checking. It is a suggestion, not proof |
| Indicator | A known bad item, such as the hash of a malicious file |
| Triage folder | A folder of important files copied from a computer, for example with KAPE |
| UTC | The common time standard used for all times, unless a column name says Local |

## Common questions

**Windows shows a SmartScreen warning.** The programs are not signed yet, so this is expected. If you downloaded Daleel from this page, choose **More info**, then **Run anyway**. If you prefer, [build it yourself](#build-it-yourself).

**My antivirus blocks it.** Daleel reads protected files and the registry, as other forensic tools do, and some antivirus programs react to that. Do not turn off your protection on a computer you use every day. Use a test computer or a virtual machine.

**Do I need Administrator rights?** Yes. Without them, many artifacts are missing and disk images do not work.

**Does it change the examined computer?** Daleel does not change the evidence files, but running any program on a live computer leaves small traces, such as a Prefetch file. For the cleanest result, examine a disk image.

**Does it send anything to the internet?** No. Collecting, searching and checking all work offline.

**An artifact is empty. Is that a problem?** Not always. It may not exist on that Windows version, or the feature may never have been used. `run_log.txt` in the results folder gives more details.

**Which disk images can it open?** `.E01`, `.dd`, `.raw`, `.img`, `.001`, `.vhd`, `.vhdx` and `.ad1`. Mount other formats first with a tool such as Arsenal Image Mounter. Unlock BitLocker drives in Windows first.

**Where do I get Sigma and YARA rules?** From the [SigmaHQ releases](https://github.com/SigmaHQ/sigma/releases) and the [YARA releases](https://github.com/VirusTotal/yara/releases). The [user guide](docs/GUIDE.md#use-sigma-and-yara-rules) shows where to put them.

## Before you rely on the results
- **Permission:** examine only computers and images you are allowed to examine.
- **Privacy:** results can hold private data, such as browsing history and chat messages. Never upload a results folder to a public place.
- **Leads and rule matches are not proof,** and finding nothing does not mean a computer is clean.
- **Keep the whole results folder.** It records the commands that were run and the SHA-256 hashes of the result files.

## Command line
`Daleel.exe` has a simple menu, and can also run without questions in scripts:

```powershell
.\Daleel.exe
.\Daleel.exe -ListModules
.\Daleel.exe -Mode Live -NoView -Zip
.\Daleel.exe -Mode Image -ImagePath F:\ -Modules Prefetch,Amcache,EventLogs
.\Daleel.exe -Mode File -FilePath D:\Export\Security.evtx -Action Csv -AllEvents
```

The [reference](docs/REFERENCE.md#command-line) explains every option.

## Build it yourself
You need only Windows 10 or 11. In the project folder, run:

```powershell
powershell -ExecutionPolicy Bypass -File .\build\Build.ps1
powershell -ExecutionPolicy Bypass -File .\gui\BuildGui.ps1
```

The first command builds `Daleel.exe` and the second builds `DaleelGUI.exe`. Both programs contain `Daleel.ps1`, so build both again if you change it.

| Folder or file | Content |
|---|---|
| `Daleel.ps1` | The collector and all artifact parsers |
| `gui/` | Source of the graphical app |
| `build/` | Source of the console program, and the build and signing scripts |
| `docs/` | User guide and reference |
| `assets/` | Logo and icons |

## More help
- **[User guide](docs/GUIDE.md):** every page, step by step, with pictures. `Daleel_User_Guide.html` is the same guide for computers without internet.
- **[Reference](docs/REFERENCE.md):** every module, option, file type and limit.
- **Found a problem?** Open an issue with your Windows version, what you did and what happened. Remove names, paths and other private data from logs and screenshots first.

## Authors
Daleel was designed and built together by:
- **Hesham Alsubaie** ([@HeshamAlsubaie](https://github.com/HeshamAlsubaie))
- **Abdulaziz Alrowaydan** ([@AbdulazizALrowaydan](https://github.com/AbdulazizALrowaydan))

## License
Daleel is free to use, change and share under the [MIT License](LICENSE). It comes without any warranty.

## Credits
- MITRE ATT&CK names: © The MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation.
- Public research and tools that helped with file formats: [ad1-forensic](https://github.com/SecurityRonin/ad1-forensic), [AD1-tools](https://github.com/al3ks1s/AD1-tools), [pyad1](https://github.com/pcbje/pyad1), [WxTCmd](https://github.com/EricZimmerman/WxTCmd), [forensicsim](https://github.com/lxndrblz/forensicsim), [Dissect](https://github.com/fox-it/dissect)
