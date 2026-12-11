from typing import BinaryIO, List, Optional

from maco import extractor, model, yara

data_big = {
    "family": "scuba",
    "version": "lotso_stuff",
    "category": ["adware"],
    "attack": ["T1204.002"],
    "capability_enabled": ["thing1"],
    "capability_disabled": ["thing2"],
    "campaign_id": ["32"],
    "identifier": ["uxuduxuduxuudux"],
    "decoded_strings": ["there", "are", "some", "strings"],
    "password": ["hunter2"],
    "mutex": ["YEAH"],
    "pipe": ["xiod"],
    "sleep_delay": 45000,
    "sleep_delay_jitter": 2500,
    "inject_exe": ["Teams.exe"],
    "other": {"misc_data": {"nested": 5}},
    "binaries": [
        {
            "datatype": "payload",
            "data": rb"\x10\x20\x30\x40",
            "other": {
                "extension": [".invalid"],
                "label": ["xor 0x04 at 0x2130-0x2134"],
                "some_junk": [1, 2, 3, 4, 5, 6],
            },
            "encryption": {
                "algorithm": "AES",
                "public_key": "afhnre9o48y",
                "key": "16884a684",
                "provider": "Microsoft",
                "mode": "block",
                "iv": "5481",
                "seed": "5",
                "nonce": "12432",
                "constants": ["53453", "34543"],
                "usage": "binary",
            },
        },
        {
            "datatype": "payload",
            "data": rb"\x50\x60\x70\x80",
            "other": {},
            "encryption": [
                {
                    "algorithm": "AES",
                    "key": "abcdefgh",
                    "usage": "binary",
                },
                {
                    "algorithm": "XOR",
                    "key": "0x84",
                    "usage": "config",
                },
            ],
        },
    ],
    "ftp": [
        {
            "username": "apple",
            "password": "bad",
            "hostname": "somewhere",
            "port": 553,
            "path": "/temporary.exe",
            "usage": "c2",
        }
    ],
    "smtp": [
        {
            "username": "user",
            "password": "pass",
            "hostname": "here.com",
            "port": 432,
            "mail_to": ["me@you.com", "you@me.com"],
            "mail_from": "your@computer.com",
            "subject": "gum leaves - next superfood!???!",
            "usage": "upload",
        }
    ],
    "http": [
        {
            "uri": "https://user:pass@blarg.com:221/malz?yeah=453&blah=yeah#a_part_of_the_page",
            "protocol": "https",
            "username": "user",
            "password": "pass",
            "hostname": "blarg.com",
            "port": 221,
            "path": "/malz",
            "query": "yeah=453&blah=yeah",
            "fragment": "a_part_of_the_page",
            "user_agent": "moonbrowser 15.86",
            "method": "GET",
            "headers": {"Application State": "yeah_what_does_a_header_look_like"},
            "max_size": 595,
            "usage": "c2",
        },
        {
            "uri": "http://differenturi.com:221",
            "protocol": "http",
            "username": "username",
            "password": "password",
            "path": "/thebad",
            "user_agent": "sunbrowser 15.86",
            "method": "GET",
            "max_size": 595,
        },
    ],
    "ssh": [
        {
            "username": "user",
            "password": "pass",
            "hostname": "bad.malware",
            "port": 99,
            "usage": "download",
        }
    ],
    "proxy": [
        {
            "protocol": "socks5",
            "username": "capsicum",
            "password": "red",
            "hostname": "192.168.0.80",
            "port": 56,
            "usage": "tunnel",
        }
    ],
    "icmp": [
        {"hostname": "192.168.0.80", "header": "DEADBEEF", "usage": "c2"},
        {"type": 14, "code": 0, "hostname": "malicious.com", "usage": "other"},
    ],
    "dns": [{"ip": "123.21.21.21", "port": 9, "hostname": "www.evil.com", "record_type": "TXT", "usage": "other"}],
    "tcp": [
        {
            "client_ip": "12.3.2.1",
            "client_port": 9584,
            "server_ip": "73.21.32.43",
            "server_port": 4,
            "usage": "c2",
        },
        {
            "client_ip": "16.8.4.2",
            "client_port": 1541,
            "server_domain": "tcpdomain.com",
            "server_port": 400,
            "usage": "upload",
        },
        {"client_ip": "127.7.4.1", "client_port": 21737},
    ],
    "udp": [
        {
            "client_ip": "12.1.1.1",
            "client_port": 2131,
            "server_ip": "73.21.32.43",
            "server_domain": "udpdomain.com",
            "server_port": 42,
            "usage": "decoy",
        },
        {
            "client_ip": "127.2.3.9",
            "client_port": 21784,
        },
    ],
    "encryption": [
        {
            "public_key": "ret45yrththbf",
            "key": "5845u304654",
            "provider": "homebrew",
            "mode": "block",
            "iv": "2432",
            "seed": "2",
            "nonce": "324324",
            "password": "Hunter2",
            "salt": "p3pp3r",
            "constants": ["53453", "8768", "34543"],
            "algorithm": "alxor",
            "usage": "binary",
        }
    ],
    "service": [
        {
            "dll": "malware.dll",
            "name": "DeviceMonitorSvc",
            "display_name": "DeviceMonitorSvc",
            "description": "Device Monitor Service",
        }
    ],
    "cryptocurrency": [
        {
            "coin": "APE",
            "address": "689fdh658790d6dr987yth84iyth7er8gtrfohyt9",
            "ransom_amount": 1.50,
            "usage": "ransomware",
        }
    ],
    "paths": [
        {"path": "C:/Windows/system32", "usage": "install"},
        {"path": "C:/user/USERNAME/xxxxx/xxxxx/", "usage": "logs"},
        {"path": "\\here\\is\\some\\place", "usage": "install"},
    ],
    "registry": [
        {
            "key": "HKLM_LOCAL_USER/some/location/to/key",
            "usage": "store_data",
        },
        {"key": "HKLM_LOCAL_USER/system/location", "usage": "read"},
    ],
    "ipc": [
        {
            "anonymous_pipe": ["cat /etc/passwd | lolcat"],
            "named_pipe": ["tide_goes_in", "tide_goes_out"],
            "usage": "tunnel",
        },
        {
            "shared_memory": b"\x00\x00\x00\x01\x00\x00\x00\x02",
            "memory_mapped_file": b"\x00\x00\x00\x01\x00\x00\x00\x02",
            "usage": "tunnel",
        },
        {
            "file": ["a_filename"],
            "socket": ["yep_a_socket"],
            "unix_domain_socket": ["this_unix_domain"],
            "memory_mapped_file": ["file_one", "file_two"],
            "message_queue": ["tasking_queue"],
            "anonymous_pipe": ["|", "||", "|||"],
            "named_pipe": ["mario", "luigi"],
            "process_names": ["python2.7"],
            "shared_memory": None,
            "usage": "decoy",
        },
    ],
    # scheduled tasks are duplicated from Maco: tests/test_helpers.py
    "scheduled_tasks": [
        {
            "raw_command": "schtasks /query /s REMOTE-PC01 /u DOMAIN\\AdminUser /p P@ssw0rd123 /fo csv /nh /v1",
            "task_type": "QUERY",
            "remote_computer": "REMOTE-PC01",
            "user_domain": "DOMAIN",
            "user_account": "AdminUser",
            "user_password": "P@ssw0rd123",
            "kill": False,
            "interactive": False,
            "no_password": False,
            "auto_delete": False,
            "v1": True,
            "force": False,
            "output_format": "CSV",
            "no_header": True,
            "add_advanced_properties": False,
            "usage": "other",
        },
        {
            "raw_command": 'C:\\System32\\schtasks.exe /ruN /tn "DeleteWorker"',
            "task_type": "RUN",
            "task_name": "DeleteWorker",
            "kill": False,
            "interactive": False,
            "no_password": False,
            "auto_delete": False,
            "v1": False,
            "force": False,
            "no_header": False,
            "add_advanced_properties": False,
            "usage": "defense_evasion",
        },
        {
            "raw_command": 'schtasks /create /tn "MyRemoteTask2" /tr "C:\\Scripts\\new\\rackup.cmd" '
            '/sc ONEVENT /st 02:00 /s REMOTE-PC01 /u DOMAIN\\AdminUser /p AdminPassword123 /ru SYSTEM /rp "" '
            "/mo 5 /et 04:00 /du 2:00 /sd 01/01/2024 /ed 12/31/2024 /hresult 0x1 /v1 /f /rl HIGHEST "
            '/delay 00:05:00 /ri 51940 /i 214 /m JAN,MAR,JUL /d 1,15 /delay 00:05:00 /ec "System"',
            "task_type": "CREATE",
            "schedule_type": "ONEVENT",
            "task_name": "MyRemoteTask2",
            "task_run": "C:\\Scripts\\new\\rackup.cmd",
            "remote_computer": "REMOTE-PC01",
            "user_domain": "DOMAIN",
            "user_account": "AdminUser",
            "user_password": "AdminPassword123",
            "run_as": "SYSTEM",
            "run_as_password": '""',
            "modifier": "5",
            "day": "1,15",
            "month": "JAN,MAR,JUL",
            "idle_time": "214",
            "start_time": "02:00",
            "interval": "51940",
            "end_time": "04:00",
            "duration": "2:00",
            "kill": False,
            "start_date": "01/01/2024",
            "end_date": "12/31/2024",
            "channel_name": "System",
            "interactive": False,
            "no_password": False,
            "auto_delete": False,
            "v1": True,
            "force": True,
            "run_level": "HIGHEST",
            "delay_time": "00:05:00",
            "hresult": "0x1",
            "no_header": False,
            "add_advanced_properties": False,
            "usage": "persistence",
        },
    ],
    "online_services": [
        {
            "service_name": "VirusTotal",
            "api_key": "AAAAaaaaAAAAaaaa",
            "identifier": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "usage": "download",
        },
        {
            "service_name": "buckets r us",
            "username": "malware_enjoyer_123",
            "password": "password123",
            "usage": "ransom",
        },
        {
            "service_name": "Bestest MMORPG",
            "container": "fancy_bucket",
            "identifier": "notmalware/benign/invoice.pdf.exe",
            "token": "xXxxXx",
            "api_key": "!@#qweASDzxc",
            "secret": "sssssshhh",
            "username": "cletus",
            "password": "hunter2",
            "region": "moon_1",
            "domain": "www.example.com",
            "url": "files.example.com/payload/?exploit=1&soup=tomato",
            "fragment": "?malware=plz&fun=yes",
            "usage": "decoy",
        },
    ],
}


class All(extractor.Extractor):
    author = "me"
    family = "evil"
    last_modified = "2020-02-02"
    yara_rule = """
    rule TmpScript
    {
        condition:
            true
    }
    """

    def run(self, stream: BinaryIO, matches: List[yara.Match]) -> Optional[model.ExtractorModel]:
        ret = model.ExtractorModel.model_validate(data_big)
        return ret
