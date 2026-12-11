<p align="center">
  <img src="docs/media/hero.webp" width="100%" alt="DEATH STAR: the Ringmast4r top hat turns inside a glass globe whose continents are made of the characters the program draws with, while red streaks fly in from every side and end on the glass in a ring">
</p>

<p align="center"><b>RINGMAST4R</b>&nbsp;&nbsp;·&nbsp;&nbsp;VERSION 1.6.4&nbsp;&nbsp;·&nbsp;&nbsp;WINDOWS AND LINUX&nbsp;&nbsp;·&nbsp;&nbsp;7 THEMES&nbsp;&nbsp;·&nbsp;&nbsp;UP TO 20 PICTURES A SECOND</p>

<p align="center">
<a href="./version_info.txt"><img src="https://img.shields.io/badge/Version-1.6.4-8A203C?style=for-the-badge&labelColor=000000" alt="Version 1.6.4"></a>
<a href="#-turn_the_log_on"><img src="https://img.shields.io/badge/Reads-Windows_Firewall_%2B_UFW-8A203C?style=for-the-badge&labelColor=000000" alt="Reads the logs of Windows Firewall and UFW"></a>
<a href="#-tech_stack---full"><img src="https://img.shields.io/badge/Python-blessed_%2B_psutil-000000?style=for-the-badge&labelColor=000000&logo=python&logoColor=white" alt="Python with blessed and psutil"></a>
<a href="#-keys_and_options"><img src="https://img.shields.io/badge/Themes-7-8A203C?style=for-the-badge&labelColor=000000" alt="7 themes"></a>
<a href="./LICENSE"><img src="https://img.shields.io/badge/Licence-BSD_2--Clause-000000?style=for-the-badge&labelColor=000000" alt="BSD 2-Clause licence"></a>
</p>

<p align="center">
<a href="https://github.com/Ringmast4r/DEATH_STAR/stargazers"><img src="https://img.shields.io/github/stars/Ringmast4r/DEATH_STAR?style=flat-square&color=8A203C&labelColor=000000" alt="Stars"></a>
<a href="https://github.com/Ringmast4r/DEATH_STAR/network/members"><img src="https://img.shields.io/github/forks/Ringmast4r/DEATH_STAR?style=flat-square&color=8A203C&labelColor=000000" alt="Forks"></a>
<a href="https://github.com/Ringmast4r/DEATH_STAR/commits/main"><img src="https://img.shields.io/github/last-commit/Ringmast4r/DEATH_STAR?style=flat-square&color=8A203C&labelColor=000000" alt="Last commit"></a>
</p>

<br>

## `> what_is_this`

```text
you@deathstar:~$ cat death-star.txt

  NAME:      DEATH STAR
  READS:     the log your own firewall keeps of what it blocked
  SHOWS:     each block in a live feed, beside a turning globe made of characters
  EXPLAINS:  what the address is, what the port is for, whether to worry
  KEEPS:     every line in a CSV file, one file a day, on your computer
  SENDS:     each public address it sees to ip-api.com, to learn its country and network. Nothing else
  STATUS:    [ 1.6.4 ]
```

Your firewall turns away strangers all day and tells nobody. DEATH STAR reads the log it keeps and puts it on the screen as it happens: who knocked, on which door, from where. It only reads. It does not scan, probe or block anything, and it looks at no machine but the one it runs on.

It is a terminal program: one Python file, two libraries. `python dashboard.py --demo` shows it with made-up traffic before you have set anything up.

`Windows` `Linux` [`Python`](https://www.python.org/) [`blessed`](https://github.com/jquast/blessed) [`psutil`](https://github.com/giampaolo/psutil) `Firewall log` `Terminal` `ASCII` `Visualization` - the blocks your firewall makes, live, beside a globe drawn in characters.

<br>

## `> screens`

<p align="center"><img src="docs/media/demo.webp" width="100%" alt="One run of the program in a terminal: the name appears out of noise, then the dashboard with the turning globe, the live feed and the system panel; the attack details open, operator mode explains the busiest address, the Death Star takes the globe's place, and the seven themes go by"></p>

One run of `python dashboard.py --demo-screenshot`, version 1.6.4, on December 11, 2026: what the program drew in a terminal of 236 by 60 characters, played back at the speed it came, with each key shown as it was pressed. The addresses, the places and the machine in the lower panel are the demo's made-up ones. [How it was filmed](tools/readme/record_dashboard.py).

<p align="center"><img src="cmd_b5byTMbUqk.gif" width="100%" alt="The same program filmed in a Windows Terminal window, in the Rainbow theme"></p>

And in a real window: Windows Terminal, filmed for version 1.6.4.

<br>

## `> what_it_does`

<p align="center"><img src="docs/media/tile-globe.webp" width="100%" alt="A globe made of characters: the whole globe as the program draws it, and a part of it close up where every character can be read"></p>
<p align="center"><img src="docs/media/tile-live-feed.webp" width="100%" alt="Every block, as it lands: the live feed with time, source, destination, port, protocol, status, service, country and kind of network"></p>
<p align="center"><img src="docs/media/tile-attack-details.webp" width="100%" alt="A opens the newest one: the attack details panel with address, place, provider, port, protocol, time and number of attempts"></p>
<p align="center"><img src="docs/media/tile-operator-mode.webp" width="100%" alt="O says what you are looking at: operator mode's analysis of the most active source, with a verdict in plain words"></p>
<p align="center"><img src="docs/media/tile-death-star.webp" width="100%" alt="D for Death Star: the station drawn in characters in place of the globe, whole and close up"></p>
<p align="center"><img src="docs/media/tile-themes.webp" width="100%" alt="Seven themes, one key: the globe in Matrix, Amber, Nord, Dracula, Mono, Rainbow and Skittles, and dimmed with L"></p>
<p align="center"><img src="docs/media/tile-stats.webp" width="100%" alt="The machine it guards: the system panel with address, system, hardware, load, memory, disk and uptime of the demo's made-up machine"></p>

<br>

## `> run_it`

```bash
git clone https://github.com/Ringmast4r/DEATH_STAR.git
cd DEATH_STAR
pip install -r requirements.txt        # blessed and psutil
python dashboard.py --demo             # made-up traffic, nothing to set up
```

| | Windows | Linux |
|:--|:--|:--|
| **Install** | `pip install blessed psutil` | `sudo apt install python3-blessed python3-psutil`, or `pip3 install blessed psutil --break-system-packages` where apt has no such packages |
| **Demo** | `python dashboard.py --demo` | `python3 dashboard.py --demo` |
| **Your own firewall** | `python dashboard.py` in a terminal opened as administrator, which is what reading the firewall's log takes | `sudo python3 dashboard.py` |
| **Without Python** | [`DEATH_STAR.exe`](DEATH_STAR.exe), the same version 1.6.4 as one file. It asks for administrator rights. It is not signed, so Windows shows a warning with “Unknown publisher” | |

If the program finds no firewall log, or one that has not been written to lately, it says so, shows how to turn logging on, and offers to go on with made-up traffic.

On a Mac the demo should run the same way, but macOS keeps no log this program reads, and we have not tried it there.

<br>

## `> turn_the_log_on`

A firewall does not write down what it blocks until it is told to.

**Windows Firewall**

1. Press `Win + R`, type `wf.msc`, press Enter.
2. Right-click **Windows Defender Firewall with Advanced Security on Local Computer** at the top of the left column, and choose **Properties**.
3. On each of the three tabs (**Domain Profile**, **Private Profile**, **Public Profile**): under **Logging** click **Customize...**, set **Log dropped packets** to **Yes**, click **OK**.
4. Click **Apply**, then **OK**.

The log is `C:\Windows\System32\LogFiles\Firewall\pfirewall.log`. Windows writes to it in batches, so new lines can arrive together, up to a minute after the packets did.

[`test_firewall.bat`](test_firewall.bat) makes lines to look at. Run it as administrator while DEATH STAR is open: it adds temporary rules that block a few outgoing connections, tries those connections so that Windows logs them, and removes its rules again.

**Linux, with UFW**

```bash
sudo ufw logging on
sudo ufw status verbose          # should say: Logging: on
```

DEATH STAR reads `/var/log/ufw.log`, or `/var/log/kern.log` where there is no such file. `--log-path` names another file. It reads UFW's lines (`[UFW BLOCK]`). Lines written by a bare iptables `LOG` rule are not read in this version.

<br>

## `> keys_and_options`

| Key | What it does |
|:--|:--|
| `D` | Death Star in place of the globe, and back |
| `O` | Operator mode: the feed counted and explained, in place of the globe |
| `A` | Attack details: the newest line in full |
| `T` | Next theme |
| `L` | Dims the globe, and back |
| `P` | Plus mode: the land in `+` signs only |
| `Space` | Stops the globe, and starts it again |
| `C` | Shows the keys along the bottom |
| `Enter` | During the opening: skip it |
| `Q`, `X` or `Esc` | Quit |

| Option | What it does |
|:--|:--|
| `--demo` | Made-up traffic: one to three new lines every two to five seconds |
| `--demo-screenshot` | Eighteen made-up lines at once, and a made-up machine in the system panel (`operator@DEATHSTAR-PC`), so a picture of your screen gives nothing of yours away |
| `--theme NAME` | The theme to start in: `matrix` (the default), `amber`, `nord`, `dracula`, `mono`, `rainbow`, `skittles` |
| `--rotation SECONDS` | How long the globe takes for one turn. 50 unless you say otherwise |
| `--log-path PATH` | The firewall log to read, if it is not where the program looks |

**What the feed says**

| Column | Meaning |
|:--|:--|
| `TIME` `SRC IP` `DST IP` `PORT` `PROTO` | When, from which address, to which of your addresses and ports, over which protocol |
| `STATUS` | `BLOCKED`: the firewall dropped it. The feed shows dropped packets only |
| `SVC` | What usually listens on that port. Fifteen ports have a name, among them SSH, RDP, SMB, MySQL, VNC and Telnet |
| `CC` | The country the address is registered in, as two letters |
| `THREAT` | The kind of network: `CLOUD` (a cloud provider), `HOSTING` (rented servers), `ISP` (a home or office line), `SAFE` (an address on your own network), `UNKNOWN` |

An address that tries five different ports within a minute is marked as a scan: from then on its lines carry `SCAN` and the number of ports as their attack type, in the attack details and in the CSV file.

**What is kept.** Every line of the feed is also written to `logs/attacks_YEAR-MONTH-DAY.csv` in the folder you started the program from, a new file each day, with twelve columns: time, source, destination, port, protocol, service, country, city, provider, threat level, attack type and action.

<br>

## `> architecture`

```mermaid
%%{init: {"theme": "dark", "themeVariables": {"primaryColor": "#1a0a0f", "primaryBorderColor": "#8A203C", "lineColor": "#ff6f8c", "clusterBkg": "#0c0407", "clusterBorder": "#52303a"}}}%%
flowchart LR
    subgraph IN["What comes in"]
        FW["The firewall's log<br/>pfirewall.log, ufw.log, kern.log"]
        DEMO["--demo<br/>made-up lines"]
    end
    subgraph CORE["dashboard.py"]
        P["FirewallLogParser<br/>follows the file,<br/>keeps the dropped packets"]
        SCAN["5 ports in 60 seconds<br/>= a scan"]
        GEO["IPIntelligence<br/>country and network<br/>of each public address"]
        G["Globe<br/>a map of 120 x 60 characters<br/>on a sphere"]
        S["System panel<br/>psutil, every 2 seconds"]
        D["Dashboard<br/>one whole screen,<br/>up to 20 times a second"]
    end
    subgraph OUT["What goes out"]
        T["Your terminal"]
        CSV["logs/attacks_DATE.csv"]
        API["ip-api.com"]
    end
    FW --> P
    DEMO --> P
    P --> SCAN --> D
    P --> GEO --> D
    GEO -. "one address at a time" .-> API
    P --> CSV
    G --> D
    S --> D
    D --> T
```

1. **The log is followed, not loaded.** `FirewallLogParser` opens the firewall's log, goes to its end and looks for new lines a hundred times a second. Only dropped packets go on. The newest twenty are kept in memory.
2. **Each address is looked up once an hour at most.** `IPIntelligence` asks ip-api.com for the country, city and provider of a public address and keeps the answer for an hour. Addresses it knows as private (those that begin `10.`, `192.168.`, `172.16.`, `127.`, `fe80:`, `fc00:`, `fd00:` or `::1`) are not sent anywhere. From the provider's name it guesses the kind of network.
3. **A scan is five ports.** For each address the program remembers which ports it tried in the last 60 seconds. At five different ones the address counts as scanning.
4. **The globe is arithmetic.** For every character cell inside the circle, the program works out which point of the sphere faces you there, looks that point up in a map of 120 by 60 characters, and picks one of nine characters by how much land is around it: `@ # % o = + - .` and `` ` ``. The method follows the Go program [SecKC-MHN-Globe](https://github.com/n0xa/SecKC-MHN-Globe).
5. **One write for each picture.** The whole screen is put together as one text with 24-bit colour codes and written at once, up to twenty times a second, so nothing flickers. Keys are read in a thread of their own, the system panel in another.

<br>

## `> tech_stack --full`

| Layer | What | Version here | What it does |
|:--|:--|:--|:--|
| Language | [Python](https://www.python.org/) | run here on 3.13.17, Windows 10 | The whole program is [`dashboard.py`](dashboard.py), 2,533 lines |
| Terminal | [blessed](https://github.com/jquast/blessed) | 1.20.0 or newer; 1.53.0 here | Size of the window, cursor moves, full-screen mode, keys |
| System | [psutil](https://github.com/giampaolo/psutil) | 5.9.0 or newer; 7.2.2 here | Processor, memory, disk, network cards, battery, uptime |
| Colour | ANSI 24-bit colour codes | | Written by the program itself. On Windows it switches the console to read them |
| Lookup | [ip-api.com](https://ip-api.com/), over HTTP, with Python's `urllib` | its free service, no key | Country, city and provider of an address |
| Log | Python's `csv` | | One file a day in `logs/` |
| Windows program | [PyInstaller](https://pyinstaller.org/) | | [`DEATH_STAR.exe`](DEATH_STAR.exe): the script and Python in one file, with [`version_info.txt`](version_info.txt) as its version sheet |
| Pictures | [three.js](https://threejs.org/) r180, [Playwright](https://playwright.dev/python/) 1.60, Pillow 13, NumPy 2.4, [pywinpty](https://github.com/andfoy/pywinpty) 3.1.2, [pyte](https://github.com/selectel/pyte) 0.8.2 | Python 3.13 | [`tools/readme/`](tools/readme): the moving picture, the film and the tiles, all drawn offline from the program's own map and from one recorded run |

**Files worth opening**

| File | What is in it |
|:--|:--|
| [`dashboard.py`](dashboard.py) | Everything: the log readers, the lookup, the globe, the panels, the keys |
| [`test_firewall.bat`](test_firewall.bat) | Makes real blocked connections on Windows, to have something to look at |
| [`requirements.txt`](requirements.txt) | The two libraries |
| [`tools/readme/record_dashboard.py`](tools/readme/record_dashboard.py) | Runs the program in a pseudo-console with the network closed, presses the keys of a tour and keeps what the terminal showed |
| [`tools/readme/hero.js`](tools/readme/hero.js) | The moving picture at the top: its globe is built from the map in `dashboard.py` |

**How it is checked.** There are no automatic tests. The film above is the check we ran: `--demo-screenshot`, the keys A, O, D, T, L, P, C and Q, and all seven themes, on Windows 10 with Python 3.13. The readers for real firewall logs, `--demo` and the other keys were read, not run, for this page. The pictures are made with `record_dashboard.py`, then `capture_demo.py`, `capture_tiles.py` and `render_hero.py` in `tools/readme/`.

<br>

## `> good_to_know`

- **One thing leaves your computer.** To name a country and a provider, the program sends each public address it sees in the log to ip-api.com, over plain HTTP. That service then knows your address and the addresses that knocked on it. The demo modes do this too, with their made-up addresses. Nothing else is sent, and there is no option yet to turn the lookup off: cut the program off from the network and the feed shows `??` and `UNKNOWN` instead.
- **The four stars on the globe are fixed.** They mark New York, London, Tokyo and Sydney. The program does not yet put the places of the addresses it sees on the globe: where a packet came from is in the feed.
- **Two numbers in operator mode stay at 0.** In version 1.6.4 the table “Threat level breakdown” and the count of scan attempts look for names the feed does not use, so they read 0 whatever happens. The lists of sources and ports and the analysis under them are right.
- **It only reads.** It opens the firewall's log for reading and changes no rule and no setting. Use it on machines that are yours or that you are allowed to watch.
- **The Windows program is not signed.** `DEATH_STAR.exe` asks for administrator rights and Windows will name no publisher. If that is not for you, run `dashboard.py`: it is the same code, and you can read it first.
- **A terminal with 24-bit colour and room.** The feed needs about 230 characters across to show all its columns; in a narrower window they are cut off on the right.
- **Licences.** The program is under the [BSD 2-Clause licence](LICENSE). The pictures are not: see [`docs/media/LICENSE.txt`](docs/media/LICENSE.txt).
- **The name.** “Death Star” belongs to Lucasfilm. This is a hobby project that borrows the word, and has nothing to do with them.

<br>

## `> related_projects`

| | |
|:--|:--|
| [**SecKC-MHN-Globe**](https://github.com/n0xa/SecKC-MHN-Globe) | The Go program whose way of drawing a globe in characters this one follows |
| [**neofetch**](https://github.com/dylanaraps/neofetch) | Where the idea for the system panel comes from |
| [**FLOCK**](https://github.com/Ringmast4r/FLOCK) | Another map of who is watching: licence plate cameras and the agencies that share them |
| [**OUI-Master-Database**](https://github.com/Ringmast4r/OUI-Master-Database) | Which maker a network card's address belongs to |

<p align="center"><img src="docs/media/foot.webp" width="100%" alt="DEATH STAR · Ringmast4r · firewall log in, globe out"></p>
