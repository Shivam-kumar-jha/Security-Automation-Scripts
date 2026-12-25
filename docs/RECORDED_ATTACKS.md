# Results on recorded attacks

Written by `python3 -m tests.recorded`. Do not edit by hand.

Source: [Security-Datasets](https://github.com/OTRF/Security-Datasets) (MIT license), version `d9d40ef`.
I did not run these attacks. Its authors did, and published the logs.

## Caught

| Attack | Events in file | Reported |
| --- | ---: | --- |
| Password spray, then Kerberoasting (PurpleSharp) | 25,993 | T1110.003, T1558.003 |
| DCSync (Empire) | 8,465 | T1003.006 |
| DCSync (Covenant) | 869 | T1003.006 |
| Overpass-the-hash (Mimikatz through Empire) | 10,271 | T1550.002 |
| Ticket request in a new logon session (Rubeus) | 3,590 | T1550.002 |
| Remote service, PsExec style (Empire) | 4,348 | T1569.002 |
| Remote service, SMBExec style (Empire) | 7,504 | T1569.002 |
| Local backdoor account (WMIC through Empire) | 12,278 | T1136 |

## Missed

| Attack | Events in file | Why |
| --- | ---: | --- |
| Service that starts a dropped program (Covenant) | 3,390 | The service runs an .exe in System32, not a shell |
| Sysinternals PsExec | 286 | Administrators use the same tool, so the service name alone proves nothing |
