#!/usr/bin/env python3
"""
OK宝藏 (okbaozang.com) X Layer Puzzle — Full 120-Step Pure-CPU Solver & Verifier.

Usage:
    python solve_okbaozang.py --dir ./puzzles

Requires:
    pip install pycryptodome
"""
import argparse
import json
import re
from collections import Counter
from pathlib import Path
from Crypto.Hash import keccak

HEX = "0123456789ABCDEF"
LAYER4_ANSWER = "NY9E14321243GCNLF7URU2V"
STAGE0_R0 = "0941DB85E4A64590D5CFD10B445EAAC1137D8B783AB6222ED885E04676D3910F"
ONCHAIN_ANSWER_COMMITMENT = "0xa3f2d47e597edd6f8c61f14a4b859af9e78729ccbe272eafda7ac33acc90b0ef"


def k256(data: bytes) -> bytes:
    return keccak.new(digest_bits=256, data=data).digest()


def decrypt_hex_file(hex_path: Path, token: bytes) -> bytes:
    ct = bytes.fromhex(hex_path.read_text(encoding="utf-8").strip())
    ks = bytearray()
    c = 0
    while len(ks) < len(ct):
        ks.extend(k256(token + c.to_bytes(4, "big")))
        c += 1
    return bytes(a ^ b for a, b in zip(ct, ks[: len(ct)]))


def decode_pieces(pieces: list[str], shifts: list[int], rmask: int = 0) -> str:
    out = []
    for i, piece in enumerate(pieces):
        pl = piece[::-1] if ((rmask >> i) & 1) else piece
        sh = shifts[i] & 0xF
        out.append("".join(HEX[(int(ch, 16) - sh) & 0xF] for ch in pl))
    return "".join(out)


def parse_step(text: str):
    lines = [ln.strip() for ln in text.splitlines()]

    # 1. Witness
    if "| 证人 | 指出的记录 |" in text and "| 记录 | 载荷 |" in text:
        witnesses, recs = {}, {}
        for ln in lines:
            m = re.match(r"^\|\s*(\d+)\s*\|\s*([0-9A-F]{4})\s*\|$", ln)
            if m:
                recs[int(m.group(1))] = m.group(2)
                continue
            m2 = re.match(r"^\|\s*(\d+)\s*\|\s*(.+?)\s*\|$", ln)
            if m2 and m2.group(1).isdigit() and "指出的记录" not in ln and "载荷" not in ln:
                val = m2.group(2).strip()
                witnesses[int(m2.group(1))] = [] if val == "无" else [int(x) for x in re.findall(r"\d+", val)]
        cands = []
        for parity in (0, 1):
            cnt = Counter()
            for w, rs in witnesses.items():
                if w % 2 == parity:
                    for r in rs:
                        cnt[r] += 1
            sel = sorted(r for r, c in cnt.items() if c >= 2)
            if len(sel) == 8:
                cands.append(([recs[r] for r in sel], {"rid": sel}))
        return ("witness", cands)

    # 2. Sparse
    if "| 序号 | 符号 | 载荷 |" in text:
        payloads = []
        for ln in lines:
            m = re.match(r"^\|\s*(\d+)\s*\|\s*\S+\s*\|\s*([0-9A-F]{4})\s*\|$", ln)
            if m:
                payloads.append((int(m.group(1)), m.group(2)))
        if len(payloads) == 8:
            payloads.sort(key=lambda x: x[0])
            return ("sparse", [([p for _, p in payloads], {})])

    # 3. Seal group
    if "| 印 | 片号 | 载荷 |" in text:
        order = []
        for ln in lines:
            if ln.startswith("一行记号："):
                order = ln.split("：", 1)[1].strip().split()
                break
        by_seal = {}
        for ln in lines:
            m = re.match(r"^\|\s*(\S+)\s*\|\s*(\d+)\s*\|\s*([0-9A-F]{4})\s*\|$", ln)
            if m and int(m.group(2)) <= 2:
                by_seal.setdefault(m.group(1), {})[int(m.group(2))] = m.group(3)
        seq, seal_aux = [], []
        for s_i, s in enumerate(order):
            if s in by_seal:
                for pno in sorted(by_seal[s]):
                    seq.append(by_seal[s][pno])
                    seal_aux.append(s_i)
        if len(seq) == 8:
            return ("seal_group", [(seq, {"seal_i": [seal_aux[i] + i + 1 for i in range(8)]})])

    # 4. Status order (supports 8 pieces for steps 1..119 and 16 pieces for step 120)
    if "| 代号 | 次序 | 状态 |" in text and "| 代号 | 载荷 |" in text:
        meta, recs = {}, {}
        for ln in lines:
            m = re.match(r"^\|\s*(K\d+)\s*\|\s*(\d+)\s*\|\s*(\S+)\s*\|$", ln)
            if m:
                meta[m.group(1)] = (int(m.group(2)), m.group(3))
                continue
            m2 = re.match(r"^\|\s*(K\d+)\s*\|\s*([0-9A-F]{4})\s*\|$", ln)
            if m2:
                recs[m2.group(1)] = m2.group(2)
        orig = sorted([(ord_n, code) for code, (ord_n, st) in meta.items() if st == "原"])
        if len(orig) in (8, 16):
            return ("status_order", [([recs[c] for _, c in orig], {"ord": [o for o, _ in orig]})])

    # 5. Permutation table
    if "| 位置 | 来源 |" in text:
        pieces, mapping = [], {}
        for ln in lines:
            if re.match(r"^[0-9A-F]{4}(\s+[0-9A-F]{4}){7}$", ln):
                pieces = ln.split()
            m = re.match(r"^\|\s*(\d+)\s*\|\s*(\d+)\s*\|$", ln)
            if m:
                mapping[int(m.group(1))] = int(m.group(2))
        if len(pieces) == 8 and len(mapping) == 8:
            inv = [""] * 8
            for pos, src in mapping.items():
                inv[src] = pieces[pos]
            return ("perm_table", [(inv, {})])

    # 6. Ledger
    if "| 行 | 变动 | 记余额 | 载荷 |" in text:
        start_bal, rows = None, []
        for ln in lines:
            if ln.startswith("起始一行："):
                start_bal = int(re.search(r"-?\d+", ln).group(0))
            m = re.match(r"^\|\s*(\d+)\s*\|\s*(-?\d+)\s*\|\s*(-?\d+)\s*\|\s*([0-9A-F]{4})\s*\|$", ln)
            if m:
                rows.append((int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)))
        if start_bal is not None:
            bal, sel_p, sel_d = start_bal, [], []
            for _, delta, rec_bal, pl in rows:
                if bal + delta == rec_bal:
                    bal = rec_bal
                    sel_p.append(pl)
                    sel_d.append(delta)
            if len(sel_p) == 8:
                return ("ledger", [(sel_p, {"delta": sel_d})])

    # 7. 8x8 Hex Grid (row-snake, shift = T[(step+i)%32] + r + c + i)
    if "| 行 | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 |" in text:
        grid = []
        for ln in lines:
            m = re.match(r"^\|\s*(\d+)\s*\|((?:\s*[0-9A-F]{4}\s*\|){8})$", ln)
            if m:
                grid.append(re.findall(r"[0-9A-F]{4}", m.group(2)))
        if len(grid) == 8:
            return ("grid8x8", [(grid, {})])

    # 8. Linked Cycle
    if "| 编号 | 标记 | 载荷 | 下一张 |" in text:
        nodes = {}
        for ln in lines:
            m = re.match(r"^\|\s*(\d+)\s*\|\s*(\d+)\s*\|\s*([0-9A-F]{4})\s*\|\s*(\d+)\s*\|$", ln)
            if m:
                nodes[int(m.group(1))] = (int(m.group(2)), m.group(3), int(m.group(4)))
        cands, seen = [], set()
        for start in sorted(nodes):
            cur, path, vis = start, [], set()
            while cur in nodes and cur not in vis and len(path) <= 8:
                vis.add(cur)
                path.append(cur)
                cur = nodes[cur][2]
            if len(path) == 8 and cur == start and frozenset(path) not in seen:
                seen.add(frozenset(path))
                for k in range(8):
                    rot = path[k:] + path[:k]
                    cands.append(([nodes[x][1] for x in rot], {}))
        if cands:
            return ("linked_cycle", cands)

    # 9. Three lists (items appearing in exactly 2 lists)
    if "名单一：" in text and "| 条目 | 载荷 |" in text:
        lists, recs = [], {}
        for ln in lines:
            if ln.startswith(("名单一：", "名单二：", "名单三：")):
                lists.append(ln.split("：", 1)[1].strip().split())
            m = re.match(r"^\|\s*(S\d+)\s*\|\s*([0-9A-F]{4})\s*\|$", ln)
            if m:
                recs[m.group(1)] = m.group(2)
        if len(lists) == 3:
            cnt = Counter(lists[0] + lists[1] + lists[2])
            sel = sorted((x for x, v in cnt.items() if v == 2), key=lambda x: int(x[1:]))
            if len(sel) == 8:
                return ("three_lists", [([recs[x] for x in sel], {})])

    # 10. Left/Right/Remainder
    if "| 段 | 左 | 右 | 余数 |" in text:
        rows = []
        for ln in lines:
            m = re.match(r"^\|\s*(\d+)\s*\|\s*([0-9A-F]{4})\s*\|\s*([0-9A-F]{4})\s*\|\s*(\d+)\s*\|$", ln)
            if m:
                rows.append((int(m.group(1)), m.group(2), m.group(3), int(m.group(4))))
        if len(rows) == 8:
            rows.sort(key=lambda x: x[0])
            return ("left_right_rem", [(rows, {})])

    # 11. Pointer Chain
    if "| 编号 | 类别 | 指向 | 载荷 |" in text:
        start, nodes = None, {}
        for ln in lines:
            if ln.startswith("起点："):
                start = int(re.search(r"\d+", ln).group(0))
            m = re.match(r"^\|\s*(\d+)\s*\|\s*(\S+)\s*\|\s*(\d+)\s*\|\s*([0-9A-F]{4})\s*\|$", ln)
            if m:
                nodes[int(m.group(1))] = (m.group(2), int(m.group(3)), m.group(4))
        if start is not None and start in nodes:
            path, cur, vis = [], start, set()
            while cur in nodes and cur not in vis and len(path) < 16:
                vis.add(cur)
                path.append(cur)
                cur = nodes[cur][1]
            if len(path) == 8:
                return ("pointer_chain", [([nodes[x][2] for x in path], {"nid": path})])

    # 12. Stem Order (shift = T[(step+i)%32] + 2*i + 1)
    if "| 场次 | 片段 |" in text:
        order, recs = [], {}
        for ln in lines:
            if ln.startswith("一行记号："):
                order = ln.split("：", 1)[1].strip().split()
            m = re.match(r"^\|\s*(\S+)\s*\|\s*([0-9A-F]{4})\s*\|$", ln)
            if m:
                recs[m.group(1)] = m.group(2)
        if len(order) == 8 and len(recs) == 8:
            return ("stem_order", [([recs[s] for s in order], {"2i+1": [2 * i + 1 for i in range(8)]})])

    raise ValueError("Unknown step format")


def solve_step_1_to_119(step: int, T_bytes: bytes, next_hex: Path, kind: str, cands):
    ct15 = bytes.fromhex(next_hex.read_text(encoding="utf-8").strip()[:30])
    target = bytes(a ^ b for a, b in zip(ct15, b"AITREASURE-STEP"))
    tb = [T_bytes[(step + i) % 32] for i in range(8)]

    def matches(R: str) -> bool:
        t_next = k256(T_bytes + R.encode("utf-8"))
        return k256(t_next + b"\x00\x00\x00\x00")[:15] == target

    if kind == "grid8x8":
        grid = cands[0][0]
        row_snake = [(r, c if r % 2 == 0 else 7 - c) for r in range(8) for c in range(8)]
        for start in range(64):
            coords = [row_snake[(start + i) % 64] for i in range(8)]
            pieces = [grid[r][c] for r, c in coords]
            shifts = [(tb[i] + coords[i][0] + coords[i][1] + i) & 0xF for i in range(8)]
            R = decode_pieces(pieces, shifts)
            if matches(R):
                return R, shifts
        raise RuntimeError(f"grid8x8 failed at step {step}")

    if kind == "left_right_rem":
        rows = cands[0][0]
        shifts = [(tb[i] + i) & 0xF for i in range(8)]
        for lr_mask in range(256):
            pieces = [rows[i][2] if ((lr_mask >> i) & 1) else rows[i][1] for i in range(8)]
            R = decode_pieces(pieces, shifts)
            if matches(R):
                return R, shifts
        raise RuntimeError(f"left_right_rem failed at step {step}")

    for pieces, aux in cands:
        shift_cands = [
            [(tb[i] + i) & 0xF for i in range(8)],
            [(tb[i] + i + 1) & 0xF for i in range(8)],
        ]
        for vec in aux.values():
            shift_cands.append([(tb[i] + vec[i]) & 0xF for i in range(8)])

        for shifts in shift_cands:
            for rev_ord in (False, True):
                seq = pieces[::-1] if rev_ord else pieces
                masks = range(256) if kind == "perm_table" and not rev_ord else (0,)
                for mask in masks:
                    R = decode_pieces(seq, shifts, mask)
                    if matches(R):
                        return R, shifts

    raise RuntimeError(f"Failed to solve step {step} ({kind})")


def main():
    ap = argparse.ArgumentParser(description="OK宝藏 120-step pure-CPU solver & verifier")
    ap.add_argument("--dir", required=True, help="Path to extracted puzzles.zip directory")
    ap.add_argument("--out", default="", help="Optional JSON output path for chain transcript")
    args = ap.parse_args()

    root = Path(args.dir)
    chain_dir = root / "chain"

    # Step 0: cli/fold.py is mathematically an identity function -> T0 = keccak256(Layer4)
    T0 = k256(LAYER4_ANSWER.encode("utf-8"))
    stage0_pt = decrypt_hex_file(chain_dir / "stage-000.hex", T0)
    assert stage0_pt.startswith(b"AITREASURE-BUNDLE\n"), "stage-000 magic mismatch"
    print(f"[stage-000] OK | T0={T0.hex()} | R0={STAGE0_R0}")

    T = k256(T0 + STAGE0_R0.encode("utf-8"))
    records = {}

    for step in range(1, 121):
        pt_bytes = decrypt_hex_file(chain_dir / f"step-{step:03d}.hex", T)
        pt = pt_bytes.decode("utf-8")
        assert pt.startswith("AITREASURE-STEP"), f"Step {step} bad magic!"
        kind, cands = parse_step(pt)

        if step == 120:
            pieces, aux = cands[0]
            shifts = [(T[(120 + i) % 32] + aux["ord"][i]) & 0xF for i in range(16)]
            R120 = decode_pieces(pieces, shifts)
            commit = "0x" + k256(R120.encode("utf-8")).hex()
            print(f"[120] {kind:<14} | T120={T.hex()}")
            print(f"      R120 (status_order formula) = {R120}")
            print(f"      keccak256(R120_utf8)        = {commit}")
            print(f"      on-chain answerCommitment() = {ONCHAIN_ANSWER_COMMITMENT}")
            print(f"      MATCH                       = {commit.lower() == ONCHAIN_ANSWER_COMMITMENT.lower()}")
            records["120"] = {"kind": kind, "T": T.hex(), "R": R120, "shifts": shifts}
            break

        next_hex = chain_dir / f"step-{step + 1:03d}.hex"
        R, shifts = solve_step_1_to_119(step, T, next_hex, kind, cands)
        records[str(step)] = {"kind": kind, "T": T.hex(), "R": R, "shifts": shifts}
        if step <= 10 or step % 20 == 0 or step == 119:
            print(f"[{step:03d}] {kind:<14} | R={R}")
        T = k256(T + R.encode("utf-8"))

    if args.out:
        Path(args.out).write_text(json.dumps(records, indent=2), encoding="utf-8")
        print(f"Saved full 120-step verification log to {args.out}")


if __name__ == "__main__":
    main()
