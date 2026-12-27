# Daleel user guide

How to use the graphical app, step by step. The pictures show sample data, and the window can look slightly different on your computer. For every option and module, see the [reference](REFERENCE.md).

By Hesham Alsubaie and Abdulaziz Alrowaydan.

1. [Before you start](#before-you-start)
2. [Collect from a running computer](#collect-from-a-running-computer)
3. [Collect with a USB kit](#collect-with-a-usb-kit)
4. [Examine an image or exported files](#examine-an-image-or-exported-files)
5. [Look through the results](#look-through-the-results)
6. [Follow the timeline](#follow-the-timeline)
7. [Review the leads](#review-the-leads)
8. [Use Sigma and YARA rules](#use-sigma-and-yara-rules)
9. [Check a list of indicators](#check-a-list-of-indicators)
10. [Compare and combine computers](#compare-and-combine-computers)
11. [Write the report](#write-the-report)
12. [If something goes wrong](#if-something-goes-wrong)

## Before you start

Daleel collects Windows evidence, such as programs that were run, USB devices, event logs and browser history. It helps you search it, find suspicious items and write a report. It works offline and needs no installation.

- **Computer:** Windows 10 or 11, with an account that can run programs as Administrator.
- **Start:** double-click `DaleelGUI.exe` and accept the Administrator prompt. The bottom left of the window should say **Administrator**.
- **Windows warning:** if the program is not signed, SmartScreen may show a warning. Compare the file's SHA-256 with the value you were given before you choose **More info** and **Run anyway**.
- **Times:** all times are UTC, unless a column name says Local.

> **Important:** Work only on computers and images you are allowed to examine. Results can hold private data, such as browsing history and chat messages.

## Collect from a running computer

![The Collect page](images/collect.png)

1. Keep **This machine** selected.
2. Choose a playbook. **Quick triage** is a good first look. **Choose modules** lets you select single artifacts.
3. In **Save to**, choose a folder on an external drive. Saving on the examined disk can overwrite deleted data.
4. Turn on **Also keep copies of the original files** if you may need the original logs and registry later. It also gives the best result with Sigma rules.
5. Read the **Ready check**. Red lines must be solved first. Yellow lines are warnings.
6. Select **Run collection**, and **Open results** when it is finished.

The run goes in stages, and each stage is saved. **Stop after this stage** ends the run without losing anything that is finished.

## Collect with a USB kit

Use this when you go to a computer on site.

1. On your own computer, choose the playbook and options on **Collect**.
2. Select **Make USB kit...** and choose a USB drive formatted as NTFS or exFAT.
3. Write down the SHA-256 that Daleel shows. It lets you check the kit later.
4. On site, connect the drive and open `Daleel_USB\DaleelGUI.exe`.
5. Check that the message at the top is green, then select **Run collection**.

![Daleel started from a USB kit](images/usb-kit.png)

Results and Daleel's temporary files are saved on the USB drive. Windows still records that the drive was connected and that the program was run, so write down the time.

> **Important:** Keep the drive connected until the run is finished. If the message at the top is red, do not use the kit until you know why.

## Examine an image or exported files

| You have | Choose | Then select |
|---|---|---|
| `.E01`, `.dd`, `.raw`, `.img`, `.001`, `.vhd`, `.vhdx` | **Image or triage folder** | The image file |
| A mounted image or a KAPE folder | **Image or triage folder** | The drive letter or folder |
| An `.ad1` that holds a Windows drive | **Image or triage folder** | The `.ad1` file |
| An `.ad1` with some files, or files you exported | **Exported files** | The files or the folder |

- **Split images:** keep all parts in one folder and choose the first one.
- **Check the image hash first** reads the whole image. If the hash stored in an E01 does not match, nothing is collected.
- **BitLocker:** unlock the drive in Windows first. Locked partitions cannot be read.

## Look through the results

![The Results page](images/results.png)

- **Choose an artifact** on the left. They are grouped by question.
- **Select a row** to see all of its fields below.
- **Search all artifacts** looks everywhere except the timeline, which has its own search.
- **Find everywhere** shows the same file, user or address in every artifact.
- **Bookmark** a row that matters, or press `Ctrl+B`, and write a note. Bookmarks go into the report.

## Follow the timeline

![The Timeline page](images/timeline.png)

Select a bar in the chart to zoom in, or enter a period and select **Apply**. From any row with a time, **Timeline: 5 minutes around** shows what happened just before and after. MFT and UsnJrnl are too large for the timeline, so search them in Results.

## Review the leads

![The Leads page](images/leads.png)

Daleel checks the results with fixed rules. Each lead says why it was raised, what to check next and which rows it is based on.

1. Read the reason and look at the rows.
2. Check the surrounding events with **Timeline: 5 minutes around**.
3. Select **Accept** or **Dismiss** and write a reason.

**Rules checked** shows which rules could not run because data is missing.

> **Important:** A lead is not proof. Having no leads does not mean the computer is clean.

## Use Sigma and YARA rules

![The Detection page](images/detection.png)

Daleel does not include these rules. Add them once, beside `DaleelGUI.exe`:

| Rules | Folder | Get them from |
|---|---|---|
| Sigma, for event logs | `Rules\Sigma` | The SigmaHQ releases on GitHub. Start with `sigma_core.zip`, extracted |
| YARA, for files | `Rules\Yara` | `yara64.exe` from the YARA releases on GitHub, and your own `.yar` files |

Select **Check event logs** or **Scan files**. Each rule that matches becomes a lead. **Run details** shows what was checked and what was not. If the original logs were not kept, only a limited Sigma check is possible.

## Check a list of indicators

![The Indicators page](images/indicators.png)

Paste hashes, IP addresses, domains, URLs, file names or paths, one per line, and select **Check**. Nothing is looked up online. MD5 hashes are not expected to match, because Daleel records SHA-1 and SHA-256.

## Compare and combine computers

- **Compare** shows what differs between two collections, for example this computer and a clean one.
- **Machines** treats several collections as one case. Add their folders, then search, view one timeline, or find items that only one computer has.

![One search across several computers](images/machines.png)

Times come from each computer's own clock. Check for differences before you rely on the order of events between computers.

## Write the report

![The Report page](images/report.png)

1. Review the open leads first. The report says how many were not reviewed.
2. Fill in the case details and your conclusions.
3. Select **Create report**, then open it and read it through.

The report is one HTML file. It holds your bookmarks, the accepted leads with their MITRE ATT&CK techniques, the limits of the examination and a hash check of the results. It can contain user names and file paths, so check it before you share it.

### One report for several computers

1. On **Machines**, select **Open collection** for each computer, then review its leads and bookmark the important rows.
2. Go back to **Machines** and choose the **Case report** view.
3. Fill in the case details and select **Create case report**.

This report shows the key events of all computers by time, which leads they share, and a hash check of every collection. It is saved in the case folder.

## If something goes wrong

| Problem | What to do |
|---|---|
| The window says **Not Administrator** | Close it, right-click the program and choose **Run as administrator** |
| Windows blocks the program completely | Build it on your own computer (see the project page), or run `Daleel.cmd` for the console version |
| An artifact has no data | Read `run_log.txt` in the results folder. The artifact may not exist on that Windows version |
| Older events are missing | Raise **Events per log** or choose a longer period, then collect again |
| **Clean leftovers** appears | An earlier run was interrupted. Close other Daleel windows and select it |
| The report names changed files | The results changed after collection. Find out why before you use them |

Keep the whole results folder. `run_record.txt` holds the commands and settings, `run_log.txt` the messages, and `run_hashes_sha256.txt` the hashes of the result files.
