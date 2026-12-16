#!/usr/bin/env python3
"""Observe an existing disposable CA fixture from outside its measured cgroup."""
import argparse
import json
import os
from pathlib import Path
import subprocess
import time


def sample(mount, cgroup):
    fs = os.statvfs(mount)
    result = {
        'used_bytes': (fs.f_blocks - fs.f_bfree) * fs.f_frsize,
        'capacity_bytes': fs.f_blocks * fs.f_frsize,
        'used_inodes': fs.f_files - fs.f_ffree,
        'capacity_inodes': fs.f_files,
    }
    for name in ('memory.current', 'memory.peak', 'memory.max', 'pids.current', 'pids.peak', 'pids.max'):
        value = (cgroup / name).read_text().strip()
        result[name] = None if value == 'max' else int(value)
    for name in ('memory.events', 'pids.events'):
        for line in (cgroup / name).read_text().splitlines():
            event, count = line.split()
            result[name + '.' + event] = int(count)
    return result


def check_budget(start, peak):
    failures = []
    for current, limit in [('used_bytes', 'capacity_bytes'), ('used_inodes', 'capacity_inodes'),
                           ('memory.peak', 'memory.max'), ('pids.peak', 'pids.max')]:
        if peak[limit] is None or peak[limit] <= 0 or peak[current] >= peak[limit]:
            failures.append(limit)
    for key in ('memory.events.max', 'memory.events.oom', 'memory.events.oom_kill', 'pids.events.max'):
        if peak[key] != start[key]:
            failures.append(key)
    return failures


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mount', type=Path)
    parser.add_argument('cgroup', type=Path)
    parser.add_argument('log', type=Path)
    parser.add_argument('driver', nargs='+')
    args = parser.parse_args()
    mount = str(args.mount.resolve(strict=True))
    mounts = Path('/proc/self/mountinfo').read_text().splitlines()
    if not any(row.split()[4] == mount and ' - tmpfs ' in row for row in mounts):
        parser.error('supply the actual CA tmpfs mount')
    if not (args.cgroup / 'cgroup.controllers').is_file() or str(os.getpid()) in (args.cgroup / 'cgroup.procs').read_text().split():
        parser.error('observe the CA cgroup v2 directory from outside the measured workload')
    with args.log.open('x') as log:
        start = sample(args.mount, args.cgroup)
        peak = start.copy()
        began = time.monotonic()
        print(json.dumps({'baseline': start}), file=log, flush=True)
        with subprocess.Popen(args.driver) as process:
            try:
                while True:
                    status = process.poll()
                    current = sample(args.mount, args.cgroup)
                    for key, value in current.items():
                        if key in ('memory.max', 'pids.max', 'capacity_bytes', 'capacity_inodes'):
                            if value != start[key]:
                                raise RuntimeError(f'budget changed during run: {key}')
                        else:
                            peak[key] = max(peak[key], value)
                    print(json.dumps({'seconds': time.monotonic() - began, **current}), file=log, flush=True)
                    if status is not None:
                        break
                    time.sleep(0.25)
            finally:
                if process.poll() is None:
                    process.kill()
        failed = check_budget(start, peak)
        print(json.dumps({'peak': peak, 'exhausted_or_unbounded': failed, 'driver_exit': status}), file=log, flush=True)
        if status or failed:
            raise SystemExit('driver failed or resource budget not met; inspect the recorded samples')


if __name__ == '__main__':
    main()
