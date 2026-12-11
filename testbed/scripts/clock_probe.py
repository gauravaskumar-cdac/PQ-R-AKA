#!/usr/bin/env python3
"""
Offset between this PC's CLOCK_REALTIME and the compute server's, for joining
UE-side and core-side timestamps ([PQT] lines) into one timeline.

Starts a one-shot UDP timestamp echo on the server over ssh, sends N probes and
reports the offset of the lowest-RTT probes (NTP-style: offset = t_server - (t0+t1)/2).
Neither host runs NTP, so the offset is measured at the start and end of every block.

  clock_probe.py [host] [server_ip] [n]   ->  JSON line {"offset_s":..., "rtt_us":..., ...}
"""
import json, socket, statistics, subprocess, sys, time

host = sys.argv[1] if len(sys.argv) > 1 else "server"
ip = sys.argv[2] if len(sys.argv) > 2 else "10.252.5.209"
n = int(sys.argv[3]) if len(sys.argv) > 3 else 300
port = 47123

server = (f"import socket,time\n"
          f"s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.bind(('0.0.0.0',{port}));s.settimeout(20)\n"
          f"print('ready',flush=True)\n"
          f"for _ in range({n}):\n"
          f"  d,a=s.recvfrom(64);s.sendto(str(time.time_ns()).encode(),a)\n")
proc = subprocess.Popen(["ssh", host, "python3", "-u", "-"], stdin=subprocess.PIPE,
                        stdout=subprocess.PIPE, text=True)
proc.stdin.write(server)
proc.stdin.close()
proc.stdout.readline()  # 'ready'

c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
c.settimeout(2)
samples = []
for _ in range(n):
    t0 = time.time_ns()
    c.sendto(b"p", (ip, port))
    ts = int(c.recv(64))
    t1 = time.time_ns()
    samples.append((t1 - t0, ts - (t0 + t1) / 2))
    time.sleep(0.002)
proc.wait(timeout=10)

samples.sort()
best = samples[: max(5, n // 10)]
print(json.dumps({
    "offset_s": round(statistics.median(o for _, o in best) / 1e9, 6),  # server - pc
    "rtt_us": round(statistics.median(r for r, _ in best) / 1e3, 1),
    "spread_us": round((max(o for _, o in best) - min(o for _, o in best)) / 1e3, 1),
    "n": n, "pc_realtime": time.time(), "pc_mono_minus_real": time.monotonic() - time.time(),
}))
