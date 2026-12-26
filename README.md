# Sentinel Lite

Small Linux security auditing tool written in C.

Scans directories, checks file permissions for insecure settings, computes SHA-256 hashes and generates simple reports.

## Build

```bash
make
```

## Usage

```bash
./sentinel <path>
```

Example:

```bash
./sentinel /scan /home/user/testdir
```
