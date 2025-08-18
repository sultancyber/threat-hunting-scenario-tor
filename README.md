# Official [Cyber Range](http://joshmadakor.tech/cyber-range) Project

<img width="400" src="https://github.com/user-attachments/assets/44bac428-01bb-4fe9-9d85-96cba7698bee" alt="Tor Logo with the onion and a crosshair on it"/>

# Threat Hunt Report: Unauthorized TOR Usage
- [Scenario Creation](https://github.com/sultancyber/threat-hunting-scenario-tor/blob/main/threat-hunting-scenario-tor-event-creation.md)

## Platforms and Languages Leveraged
- Windows 11 Virtual Machines (Microsoft Azure)
- EDR Platform: Microsoft Defender for Endpoint
- Kusto Query Language (KQL)
- Tor Browser

##  Scenario

Management suspects that some employees may be using TOR browsers to bypass network security controls because recent network logs show unusual encrypted traffic patterns and connections to known TOR entry nodes. Additionally, there have been anonymous reports of employees discussing ways to access restricted sites during work hours. The goal is to detect any TOR usage and analyze related security incidents to mitigate potential risks. If any use of TOR is found, notify management.

### High-Level TOR-Related IoC Discovery Plan

- **Check `DeviceFileEvents`** for any `tor(.exe)` or `firefox(.exe)` file events.
- **Check `DeviceProcessEvents`** for any signs of installation or usage.
- **Check `DeviceNetworkEvents`** for any signs of outgoing connections over known TOR ports.

---

## Steps Taken

### 1. Searched the `DeviceFileEvents` Table

Searched for any file that had the string "tor" in it and discovered what looks like the user "employee" downloaded a TOR installer, did something that resulted in many TOR-related files being copied to the desktop. These events began at `2025-08-15T15:58:28.9976629Z`.

**Query used to locate events:**

```kql
DeviceFileEvents  
| where DeviceName == "win-11-sul"  
| where InitiatingProcessAccountName == "sjarad"  
| where FileName contains "tor"  
| where Timestamp  >= datetime(2025-08-15T15:58:28.9976629Z)
| order by Timestamp desc  
| project Timestamp, DeviceName, ActionType, FileName, FolderPath, SHA256, Account = InitiatingProcessAccountName

```
<img width="1212" h alt="image" src="https://github.com/user-attachments/assets/a97f1634-a4c8-4796-9225-0f140f839a2f" />


---

### 2. Searched the `DeviceProcessEvents` Table

Searched for any `ProcessCommandLine` that contained the string "tor-browser-windows-x86_64-portable-14.0.1.exe". Based on the logs returned, at `2025-08-15T16:01:49.4713829Z`, an employee on the "win-11-sul" device ran the file `tor-browser-windows-x86_64-portable-14.5.5.exe` from their Downloads folder, using a command that triggered a silent installation.

**Query used to locate event:**

```kql

DeviceProcessEvents
| where DeviceName  == 'win-11-sul'
| where ProcessCommandLine contains "tor-browser"
| project Timestamp, DeviceName, AccountName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine
| sort by Timestamp desc

```
<img width="1212" alt="image" src="https://github.com/user-attachments/assets/b7d0b705-4ecb-41bd-81b6-890526591f1b" />


---

### 3. Searched the `DeviceProcessEvents` Table for TOR Browser Execution

Searched for any indication that user "sjarad" actually opened the TOR browser. There was evidence that they did open it at `2025-08-16T00:26:14.1111121Z`. There were several other instances of `firefox.exe` (TOR) as well as `tor.exe` spawned afterwards.

**Query used to locate events:**

```kql
DeviceProcessEvents  
| where DeviceName == "win-11-sul"  
| where FileName has_any ("tor.exe", "firefox.exe", "tor-browser.exe")  
| project Timestamp, DeviceName, AccountName, ActionType, FileName, FolderPath, SHA256, ProcessCommandLine  
| order by Timestamp desc
```
<img width="1212" alt="image" src="https://github.com/user-attachments/assets/2662fe0f-ebcc-4c99-9fdc-b98dfe08c246" />


---

### 4. Searched the `DeviceNetworkEvents` Table for TOR Network Connections

At 2025-08-15T16:03:15.7392728Z,, the user account “sjarad” on the device “win-11-sul” successfully made a network connection using Firefox, which was launched from the Tor Browser folder on the user’s desktop. The connection went to the local IP address 127.0.0.1 on port 9150, which is typically used by the Tor service to route traffic anonymously. There were a couple other connections sites over port 443.

**Query used to locate events:**

```kql
DeviceNetworkEvents
| where DeviceName == 'win-11-sul'
| where InitiatingProcessAccountName  != 'system'
| where RemotePort in ("9001","9030","9040","9050","9051","9150")
|project Timestamp, DeviceName, InitiatingProcessAccountName ,ActionType, RemoteIP, RemotePort, RemoteUrl, InitiatingProcessFileName, InitiatingProcessFolderPath
|order by Timestamp desc

```

<img width="1212" alt="image" src="https://github.com/user-attachments/assets/cb5fff30-7b80-49ff-bdce-5bd668b0f879" />


---

<h1>Chronological Events</h1>

<h2>File Download – Tor Installer</h2>
<ul>
  <li><strong>Timestamp:</strong> 2025-08-15T15:58:28.9976629Z</li>
  <li><strong>Event:</strong> The user “sjarad” downloaded the file tor-browser-windows-x86_64-portable-14.5.5.exe to the Downloads folder.</li>
  <li><strong>Action:</strong> File download detected.</li>
  <li><strong>File Path:</strong><br><code>C:\Users\sjarad\Downloads\tor-browser-windows-x86_64-portable-14.5.5.exe</code></li>
  <li><strong>Hash (SHA256):</strong><br><code>6d38a13c6a5865b373ef1e1ffcd31b3f359abe896571d2…</code></li>
</ul>

<h2>Process Execution – Tor Browser Installation</h2>
<ul>
  <li><strong>Timestamp:</strong> 2025-08-15T16:01:49.4713829Z</li>
  <li><strong>Event:</strong> The user “sjarad” executed the installer tor-browser-windows-x86_64-portable-14.5.5.exe from the Downloads folder.</li>
  <li><strong>Action:</strong> Process creation detected, indicating a silent installation.</li>
  <li><strong>Command:</strong><br><code>tor-browser-windows-x86_64-portable-14.5.5.exe /S</code></li>
  <li><strong>File Path:</strong><br><code>C:\Users\sjarad\Downloads\tor-browser-windows-x86_64-portable-14.5.5.exe</code></li>
</ul>

<h2>File Creation – Tor Browser Components</h2>
<ul>
  <li><strong>Timestamp:</strong> 2025-08-15T16:02:11.0000000Z</li>
  <li><strong>Event:</strong> Multiple Tor-related files were created under the Desktop Tor Browser directory, confirming installation.</li>
  <li><strong>Action:</strong> File creation events detected.</li>
  <li><strong>File Paths:</strong><br>
    <code>C:\Users\sjarad\Desktop\Tor Browser\Browser\Tor-Launcher.txt</code><br>
    <code>C:\Users\sjarad\Desktop\Tor Browser\Browser\Torbutton.txt</code><br>
    <code>C:\Users\sjarad\Desktop\Tor Browser\Browser\tor.txt</code>
  </li>
  <li><strong>Associated Hashes:</strong><br>
    <code>d4fd98d0…</code><br>
    <code>73b2a217…</code><br>
    <code>47b54ed1…</code>
  </li>
</ul>

<h2>Process Execution – Tor Browser Launch</h2>
<ul>
  <li><strong>Timestamp:</strong> 2025-08-16T00:26:14.1111121Z</li>
  <li><strong>Event:</strong> The user “sjarad” launched the Tor Browser. Subsequent processes were observed (firefox.exe and tor.exe), confirming the browser started successfully.</li>
  <li><strong>Action:</strong> Process execution detected.</li>
  <li><strong>File Path (Tor Executable):</strong><br><code>C:\Users\sjarad\Desktop\Tor Browser\Browser\Tor\tor.exe</code></li>
  <li><strong>File Path (Firefox Executable):</strong><br><code>C:\Users\sjarad\Desktop\Tor Browser\Browser\firefox.exe</code></li>
</ul>

<h2>Network Connection – Tor Network</h2>
<ul>
  <li><strong>Timestamp:</strong> 2025-08-15T16:03:15.7392728Z</li>
  <li><strong>Event:</strong> The user “sjarad” established a network connection via Firefox (Tor).</li>
  <li><strong>Action:</strong> Outbound connection to local Tor SOCKS proxy detected.</li>
  <li><strong>Connection Details:</strong><br>
    Local Proxy: <code>127.0.0.1:9150</code> (Tor SOCKS proxy)<br>
    Additional Traffic: HTTPS connections over port <code>443</code>
  </li>
  <li><strong>Initiating Process File Path:</strong><br><code>C:\Users\sjarad\Desktop\Tor Browser\Browser\firefox.exe</code></li>
</ul>

<h2>6. File Creation – Tor Shopping List</h2>
<ul>
  <li><strong>Timestamp:</strong> 2025-08-15T19:32:56Z</li>
  <li><strong>Event:</strong> The file tor-shopping-list.txt.txt was renamed on the Desktop.</li>
  <li><strong>Action:</strong> File rename detected.</li>
  <li><strong>File Path:</strong><br><code>C:\Users\sjarad\Desktop\tor-shopping-list.txt.txt</code></li>
</ul>
<ul>
  <li><strong>Timestamp:</strong> 2025-08-15T19:32:59Z</li>
  <li><strong>Event:</strong> A shortcut tor-shopping-list.txt.lnk was created in the user’s AppData folder.</li>
  <li><strong>Action:</strong> File creation detected.</li>
  <li><strong>File Path:</strong><br><code>C:\Users\sjarad\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\tor-shopping-list.txt.lnk</code></li>
</ul>
<ul>
  <li><strong>Timestamp:</strong> 2025-08-15T19:34:06Z</li>
  <li><strong>Event:</strong> The file tor-shopping-list.txt.txt on the Desktop was created.</li>
  <li><strong>Action:</strong> File creation then modification detected. Potentially indicating a list of notes related to their Tor browser activities.</li>
  <li><strong>File Path:</strong><br><code>C:\Users\sjarad\Desktop\tor-shopping-list.txt.txt</code></li>
</ul>

<h1>Summary of Events</h1>
<p>
On August 15, 2025 at 15:58 UTC, user “sjarad” downloaded the Tor Browser installer to their Downloads folder.<br><br>
Shortly after, the user “sjarad” executed the installer using a silent installation mode, resulting in multiple Tor-related files being created on the Desktop under Tor Browser\Browser.<br><br>
On August 16, 2025 at 00:26 UTC, “sjarad” launched the Tor Browser, confirmed by the creation of firefox.exe and tor.exe processes.<br><br>
Network logs show successful connections to 127.0.0.1:9150 (Tor local proxy) and subsequent encrypted HTTPS (443) connections, confirming that Tor was actively used for anonymous browsing.<br><br>
File activity shows the creation, renaming, and modification of tor-shopping-list.txt files on the Desktop and AppData folders.
</p>

<h1>Response Taken</h1>
<p>
TOR usage was confirmed on endpoint win-11-sul by the user sjarad. The device was isolated and the user's direct manager was notified.
</p>
