# Port Crawler

Port Crawler scans your network with [masscan](https://github.com/robertdavidgraham/masscan), remembers every scan, and tells you what changed: a port that opened, a service that stopped answering, a web server that was upgraded.

![A report listing six open ports on four hosts, with one new, one gone and one changed](images/report.png)

It is one Python file. There is nothing to `pip install` and no server to run. If you already use Elasticsearch or OpenSearch, it can send results there too.

**Only scan networks you own or have permission to scan.**

## Start

You need Python 3.9 or later, and masscan (`sudo apt install masscan`, `sudo dnf install masscan` or `brew install masscan`).

```
git clone https://github.com/silvercyph3r/port-crawler-py
cd port-crawler-py
sudo ./port-crawler.py --ip 192.168.1.0/24 --ports 22 80 443 --html report.html
```

masscan sends raw packets, so scanning needs `sudo`. `./install.sh` does the same setup for you and adds a `port-crawler` command.

You get something like this, and the same thing as a page in `report.html`:

```
192.168.1.10
  22/tcp     ssh      SSH-2.0-OpenSSH_9.6
  80/tcp     http     nginx/1.28.0
192.168.1.31
  23/tcp     telnet   BusyBox v1.36 login:

3 open ports on 2 hosts

Since 2026-12-25 01:00:
  new      192.168.1.31 23/tcp BusyBox v1.36 login:
  gone     192.168.1.40 9100/tcp (did not answer this time)
  changed  192.168.1.10 80/tcp nginx/1.26.2 -> nginx/1.28.0
```

"Gone" means the port did not answer. A lost packet looks the same as a closed port, so check before you celebrate.

## Scan every night

Put what to scan in [`masscan.conf`](masscan.conf), then add a line with `sudo crontab -e`:

```
0 1 * * * /path/to/port-crawler-py/port-crawler.py --config /path/to/masscan.conf --html /path/to/report.html
```

Each scan is compared with the last one of the same targets and ports. `port-crawler.py --history` lists them all.

## Options

| Option | What it does |
| --- | --- |
| `--ip` | Addresses, ranges or networks to scan |
| `--ports` | Ports to scan, such as `22 80 8000-9000` |
| `--config` | Use a masscan config file instead of `--ip` and `--ports` |
| `--rate` | Packets per second. The default is 1000 |
| `--html`, `--csv` | Write a report or a spreadsheet |
| `--test` | Print the results and store nothing |
| `--history` | List past scans |
| `--data` | Where to keep the history. The default is `.port-crawler` in your home folder, or `/var/lib/port-crawler` for root |
| `--from-json` | Read a masscan JSON file instead of scanning |
| `--elastic` | Also upload to Elasticsearch or OpenSearch |
| `-- ...` | Anything after two dashes goes straight to masscan, such as `-- -e eth0` |

## Elasticsearch and OpenSearch

```
sudo ./port-crawler.py --config masscan.conf --index_prefix portscans --elastic https://user:password@search.example.com:9200
```

To keep the password out of the process list, set `PORT_CRAWLER_ELASTIC` to the address, or `PORT_CRAWLER_API_KEY` to an API key. Use `--elastic-ca` if your server has a private certificate authority.

If you name no server but one is running on this machine at port 9200, results go there, as they always have. `--elastic none` turns that off.

Each result is one document in the same shape as before. Index names now look like `portscans2026-12-26_01-00`: the old names had a colon in them, which Elasticsearch 7 and later refuse. `kibana-export.json` is the original dashboard ([screenshot](images/port-crawler.png)), saved from Kibana 6. It has not been checked against newer versions.

## If something goes wrong

- **"Try again with sudo"**: masscan needs raw network access.
- **Nothing found on a network you know is busy**: masscan may have picked the wrong network card. Add `-- -e eth0`, with your card's name.
- **Missing ports**: lower `--rate`. Home routers and Wi-Fi drop packets when pushed.

## Tests

```
python3 -m unittest discover tests
```

They use a stand-in for masscan, so they need no root and send nothing to the network.

## Credits

[Spencer Heywood](https://github.com/heywoodlh) wrote Port Crawler. This is a fork of [heywoodlh/port-crawler-py](https://github.com/heywoodlh/port-crawler-py), which has no licence, so ask him before you reuse the code outside GitHub.
