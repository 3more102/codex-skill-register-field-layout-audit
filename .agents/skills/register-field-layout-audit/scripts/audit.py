#!/usr/bin/env python3
"""Offline bit-field specification audit, with explicit unknown declarations."""
import argparse
import itertools
import json
import os
import re
import stat
import sys

MAX_BYTES = 1048576
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.:-]{0,79}\Z")
HEX = re.compile(r"0x[0-9a-fA-F]{1,64}\Z")
ACCESS = {"ro", "rw", "wo", "w1c", "w1s", "rc", "reserved"}

class Invalid(ValueError):
    pass

def strict_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise Invalid("duplicate JSON key")
        result[key] = value
    return result

def parse_integer(token):
    if len(token) > 80:
        raise Invalid("integer token too long")
    return int(token)

def reject_number(_):
    raise Invalid("noninteger or nonfinite JSON number")

def load(path):
    before = os.lstat(path)
    if not stat.S_ISREG(before.st_mode):
        raise Invalid("input must be a regular file, not a link or special file")
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_BINARY", 0))
    with os.fdopen(fd, "rb") as stream:
        after = os.fstat(stream.fileno())
        if not stat.S_ISREG(after.st_mode) or (before.st_dev, before.st_ino) != (after.st_dev, after.st_ino):
            raise Invalid("input changed or is not regular")
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise Invalid("input exceeds 1 MiB")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=strict_pairs,
                      parse_int=parse_integer, parse_float=reject_number,
                      parse_constant=reject_number)

def shape(obj, required, optional=()):
    if not isinstance(obj, dict) or not set(required) <= set(obj) or set(obj) - set(required) - set(optional):
        raise Invalid("unexpected or missing declaration")

def identifier(value):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise Invalid("invalid identifier")
    return value

def number(value, lower, upper):
    if type(value) is not int or not lower <= value <= upper:
        raise Invalid("integer outside permitted input range")
    return value

def unsigned(value):
    if value is None:
        return None
    if type(value) is int and 0 <= value < 2**264:
        return value
    if isinstance(value, str) and HEX.fullmatch(value):
        return int(value, 16)
    raise Invalid("expected nonnegative bounded integer, hex string or null")

def mask(lsb, width):
    return ((1 << width) - 1) << lsb

def gaps(missing, width):
    out = []
    i = 0
    while i < width:
        if not (missing >> i) & 1:
            i += 1
            continue
        start = i
        while i < width and (missing >> i) & 1:
            i += 1
        out.append({"lsb": start, "end_exclusive": i})
    return out

def normalize(doc):
    shape(doc, {"schema_version", "registers"})
    if type(doc["schema_version"]) is not int or doc["schema_version"] != 1:
        raise Invalid("schema_version must be integer 1")
    regs = doc["registers"]
    if not isinstance(regs, list) or not 1 <= len(regs) <= 64:
        raise Invalid("register array must have 1..64 records")
    result, seen, total = [], set(), 0
    for reg in regs:
        shape(reg, {"name", "width", "reset", "reserved_mask", "fields"},
              {"require_full_coverage", "require_known_reset"})
        name = identifier(reg["name"])
        if name in seen:
            raise Invalid("duplicate register name")
        seen.add(name)
        width = number(reg["width"], 1, 256)
        reset, reserved = unsigned(reg["reset"]), unsigned(reg["reserved_mask"])
        complete = reg.get("require_full_coverage", False)
        known = reg.get("require_known_reset", False)
        if type(complete) is not bool or type(known) is not bool:
            raise Invalid("policy flags must be booleans")
        fields = reg["fields"]
        if not isinstance(fields, list) or len(fields) > 64:
            raise Invalid("at most 64 fields per register")
        total += len(fields)
        if total > 512:
            raise Invalid("more than 512 fields")
        rows, names = [], set()
        for f in fields:
            shape(f, {"name", "lsb", "width", "access", "reset"})
            key = identifier(f["name"])
            if key in names:
                raise Invalid("duplicate field name")
            names.add(key)
            off, size = number(f["lsb"], 0, 256), number(f["width"], 1, 256)
            access = f["access"]
            if not isinstance(access, str) or access not in ACCESS:
                raise Invalid("unsupported access declaration")
            rows.append((key, off, size, access, unsigned(f["reset"])))
        result.append((name, width, reset, reserved, complete, known, rows))
    return result

def audit(doc):
    regs = normalize(doc)
    outputs = []
    all_findings = 0
    for name, width, reset, reserved, complete, known, fields in regs:
        domain = mask(0, width)
        findings, valid, resets_unknown = [], [], []
        covered, declared_reserved, checked = 0, 0, 0
        if reset is None and known:
            findings.append({"code": "unknown_register_reset"})
        reset_ok = reset is not None and reset <= domain
        if reset is not None and not reset_ok:
            findings.append({"code": "register_reset_out_of_range"})
        for key, off, size, access, freset in fields:
            freset_ok = freset is not None and freset < (1 << size)
            if freset is None:
                resets_unknown.append(key)
                if known:
                    findings.append({"code": "unknown_field_reset", "field": key})
            elif not freset_ok:
                findings.append({"code": "field_reset_out_of_range", "field": key})
            if off + size > width:
                findings.append({"code": "field_out_of_range", "field": key})
                continue
            bits = mask(off, size)
            valid.append((key, bits))
            covered |= bits
            if access == "reserved":
                declared_reserved |= bits
            if reset_ok and freset_ok:
                checked += 1
                observed = (reset >> off) & ((1 << size) - 1)
                if observed != freset:
                    findings.append({"code": "reset_mismatch", "field": key,
                                     "register_bits": hex(observed), "field_reset": hex(freset)})
        for a, b in itertools.combinations(valid, 2):
            overlap = a[1] & b[1]
            if overlap:
                findings.append({"code": "field_overlap", "fields": [a[0], b[0]],
                                 "mask": hex(overlap)})
        unseen = domain & ~covered
        if complete and unseen:
            findings.append({"code": "uncovered_bits", "mask": hex(unseen)})
        reserved_status = "not_declared"
        if reserved is not None:
            reserved_status = "match"
            if reserved > domain:
                findings.append({"code": "reserved_mask_out_of_range"})
                reserved_status = "invalid"
            else:
                mismatch = reserved ^ declared_reserved
                if mismatch:
                    findings.append({"code": "reserved_mask_mismatch", "mask": hex(mismatch)})
                    reserved_status = "mismatch"
        all_findings += len(findings)
        outputs.append({"register": name, "width": width, "fields": len(fields),
                        "covered_mask": hex(covered), "uncovered_mask": hex(unseen),
                        "gaps": gaps(unseen, width), "declared_reserved_mask": hex(declared_reserved),
                        "reserved_mask_status": reserved_status, "reset_register_known": reset is not None,
                        "field_resets_unknown": resets_unknown, "reset_fields_compared": checked,
                        "findings": findings})
    return {"status": "fail" if all_findings else "pass", "register_count": len(regs),
            "finding_count": all_findings, "registers": outputs}

def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest")
    args = parser.parse_args()
    try:
        result = audit(load(args.manifest))
    except (OSError, UnicodeError, ValueError, RecursionError) as exc:
        print(json.dumps({"status": "invalid_input", "error":
                          str(exc) if isinstance(exc, Invalid) else type(exc).__name__},
                         sort_keys=True))
        return 2
    print(json.dumps(result, sort_keys=True))
    return int(result["status"] == "fail")

if __name__ == "__main__":
    sys.exit(main())
