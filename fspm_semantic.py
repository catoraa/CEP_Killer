"""FSP-M semantic analysis for AMI OC-policy CEP synchronization."""

from __future__ import annotations

from dataclasses import dataclass
from types import ModuleType

from capstone import CS_ARCH_X86, CS_GRP_CALL, CS_GRP_JUMP, CS_MODE_32, Cs
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_OP_REG


POLICY_GATE_DISP = 0x1C
POLICY_GATE_MASK = 1
MAX_PATH_INSTRUCTIONS = 20000
MAX_PROVIDER_INSTRUCTIONS = 20000


@dataclass(frozen=True)
class PolicyGate:
    start: int
    test_bytes: str
    branch_bytes: str
    zero_entry: int
    full_entry: int


@dataclass
class PathSummary:
    start: int
    instructions: dict[int, object]
    calls: list[tuple[int, int]]
    terminals: list[tuple[str, int]]


@dataclass(frozen=True)
class CepCall:
    call_site: int
    helper: int
    pushes_hex: tuple[str, ...]
    ia_gt_evidence: tuple[str, ...]


@dataclass
class ProviderSummary:
    start: int
    instructions: dict[int, object]
    calls: list[tuple[int, int]]
    cep_calls: list[CepCall]
    command_37_family_count: int


@dataclass
class SemanticRegion:
    gate: PolicyGate
    zero_path: PathSummary
    full_path: PathSummary
    join: int
    block_size: int
    provider: ProviderSummary
    cep_call: CepCall
    zero_provider_call_site: int | None
    full_provider_call_site: int | None


class FspmSemanticAnalyzer:
    def __init__(self, base: ModuleType):
        self.base = base

    @staticmethod
    def direct_target(insn) -> int | None:
        if not insn.operands:
            return None
        operand = insn.operands[0]
        if operand.type != X86_OP_IMM:
            return None
        return int(operand.imm)

    def decode_one(self, te_body: bytes, address: int, range_end: int):
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True
        return next(
            md.disasm(te_body[address : min(range_end, address + 16)], address),
            None,
        )

    @staticmethod
    def is_policy_gate_test(insn) -> bool:
        if insn is None or insn.mnemonic != "test" or len(insn.operands) != 2:
            return False
        memory, immediate = insn.operands
        if memory.type != X86_OP_MEM or immediate.type != X86_OP_IMM:
            return False
        if int(immediate.imm) != POLICY_GATE_MASK:
            return False
        if memory.mem.disp != POLICY_GATE_DISP:
            return False
        if memory.size != 1:
            return False
        return bool(memory.mem.base)

    def find_policy_gates(
        self,
        te_body: bytes,
        text_ranges: list[tuple[int, int]],
    ) -> list[PolicyGate]:
        gates: list[PolicyGate] = []
        for range_start, range_end in text_ranges:
            for relative_hit in self.base.find_all(
                te_body[range_start:range_end],
                b"\x1c\x01",
            ):
                hit = range_start + relative_hit
                candidates = {
                    start
                    for start in (hit - 2, hit - 3, hit - 4, hit - 5, hit - 6)
                    if range_start <= start
                }
                test_insn = None
                for address in sorted(candidates, reverse=True):
                    decoded = self.decode_one(te_body, address, range_end)
                    if (
                        decoded is not None
                        and decoded.address + decoded.size == hit + 2
                        and self.is_policy_gate_test(decoded)
                    ):
                        test_insn = decoded
                        break
                if test_insn is None:
                    continue
                branch_address = test_insn.address + test_insn.size
                branch = self.decode_one(te_body, branch_address, range_end)
                if (
                    branch is None
                    or not branch.group(CS_GRP_JUMP)
                    or branch.mnemonic == "jmp"
                ):
                    continue
                full_entry = self.direct_target(branch)
                if full_entry is None:
                    continue
                if not (range_start <= full_entry < range_end):
                    continue
                gates.append(
                    PolicyGate(
                        start=test_insn.address,
                        test_bytes=test_insn.bytes.hex(" ").upper(),
                        branch_bytes=branch.bytes.hex(" ").upper(),
                        zero_entry=branch.address + branch.size,
                        full_entry=full_entry,
                    )
                )
        unique = {
            (item.start, item.zero_entry, item.full_entry): item for item in gates
        }
        return sorted(unique.values(), key=lambda item: item.start)

    def walk_path(
        self,
        te_body: bytes,
        start: int,
        text_ranges: list[tuple[int, int]],
        *,
        max_instructions: int = MAX_PATH_INSTRUCTIONS,
    ) -> PathSummary:
        instructions: dict[int, object] = {}
        calls: list[tuple[int, int]] = []
        terminals: list[tuple[str, int]] = []
        worklist = [start]
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True

        while worklist:
            address = worklist.pop()
            if address in instructions:
                continue
            range_start, range_end = self.base.range_containing(
                address,
                text_ranges,
            )
            while True:
                if address in instructions:
                    break
                if len(instructions) >= max_instructions:
                    raise self.base.PatchError(
                        f"Path analysis from {start:#x} exceeded "
                        f"{max_instructions} instructions"
                    )
                insn = next(
                    md.disasm(te_body[address : min(range_end, address + 16)], address),
                    None,
                )
                if insn is None:
                    raise self.base.PatchError(
                        f"Could not decode control flow at {address:#x} from {start:#x}"
                    )
                instructions[insn.address] = insn
                next_address = insn.address + insn.size

                if insn.mnemonic == "ret":
                    terminals.append(("ret", next_address))
                    break

                if insn.group(CS_GRP_CALL):
                    target = self.direct_target(insn)
                    if target is None:
                        raise self.base.PatchError(
                            f"Indirect call in path from {start:#x} "
                            f"at {insn.address:#x}"
                        )
                    calls.append((insn.address, target))
                    address = next_address
                    continue

                if insn.mnemonic == "jmp":
                    target = self.direct_target(insn)
                    if target is None:
                        raise self.base.PatchError(
                            f"Indirect jump in path from {start:#x} "
                            f"at {insn.address:#x}"
                        )
                    if not (range_start <= target < range_end):
                        raise self.base.PatchError(
                            f"Path from {start:#x} jumps outside its text range"
                        )
                    terminals.append(("jmp", target))
                    break

                if insn.group(CS_GRP_JUMP):
                    target = self.direct_target(insn)
                    if target is None:
                        raise self.base.PatchError(
                            f"Indirect conditional jump from {start:#x} "
                            f"at {insn.address:#x}"
                        )
                    if not (range_start <= target < range_end):
                        raise self.base.PatchError(
                            f"Conditional jump from {start:#x} leaves its text range"
                        )
                    worklist.append(target)
                    worklist.append(next_address)
                    break

                address = next_address
                if not (range_start <= address < range_end):
                    raise self.base.PatchError(
                        f"Path from {start:#x} falls outside its text range"
                    )

        return PathSummary(
            start=start,
            instructions=instructions,
            calls=sorted(set(calls)),
            terminals=sorted(set(terminals)),
        )

    @staticmethod
    def unique_path_exit(summary: PathSummary) -> int | None:
        if not summary.terminals:
            return None
        kinds = {kind for kind, _ in summary.terminals}
        targets = {target for _, target in summary.terminals}
        if len(kinds) != 1 or len(targets) != 1:
            return None
        return next(iter(targets))

    def find_four_argument_pushes(
        self,
        te_body: bytes,
        call_site: int,
        helper: int,
        text_ranges: list[tuple[int, int]],
    ) -> list[object] | None:
        range_start, _ = self.base.range_containing(call_site, text_ranges)
        earliest = max(range_start, call_site - 0x40)
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        md.detail = True

        for window_start in range(earliest, call_site):
            instructions = list(
                md.disasm(
                    te_body[window_start : call_site + 5],
                    window_start,
                )
            )
            if not instructions:
                continue
            call_insn = instructions[-1]
            if call_insn.address != call_site or call_insn.mnemonic != "call":
                continue
            if self.direct_target(call_insn) != helper:
                continue

            pushes = []
            valid = True
            for insn in reversed(instructions[:-1]):
                if insn.group(CS_GRP_CALL) or insn.mnemonic in {"ret", "leave"}:
                    valid = False
                    break
                if insn.group(CS_GRP_JUMP):
                    valid = False
                    break
                if insn.mnemonic == "push":
                    pushes.append(insn)
                    if len(pushes) == 4:
                        break
                    continue
                if not pushes:
                    continue
                if insn.mnemonic in {"pop", "enter"}:
                    valid = False
                    break
                if insn.mnemonic in {"add", "sub", "and"} and insn.operands:
                    first = insn.operands[0]
                    if first.type == X86_OP_REG and insn.reg_name(first.reg) == "esp":
                        valid = False
                        break
            if valid and len(pushes) == 4:
                return pushes
        return None

    @staticmethod
    def ia_gt_evidence(
        provider_instructions: dict[int, object],
        call_site: int,
    ) -> tuple[str, ...]:
        evidence: list[str] = []
        for address in sorted(provider_instructions):
            if not (call_site - 0x50 <= address < call_site):
                continue
            insn = provider_instructions[address]
            for operand in insn.operands:
                if (
                    operand.type == X86_OP_MEM
                    and insn.reg_name(operand.mem.base) == "ebp"
                    and operand.mem.disp == 0x38
                ):
                    evidence.append(f"{address:#x}: policy+0x38")
            if insn.mnemonic in {"shr", "shl"} and insn.operands:
                value = insn.operands[-1]
                if value.type == X86_OP_IMM and int(value.imm) in {0x18, 0x19}:
                    evidence.append(
                        f"{address:#x}: ratio-bit-shift {int(value.imm):#x}"
                    )
            if insn.mnemonic in {"and", "or"} and insn.operands:
                value = insn.operands[-1]
                if value.type == X86_OP_IMM and int(value.imm) in {1, 2, 4, 8, 0xC}:
                    evidence.append(f"{address:#x}: cep-mask {int(value.imm):#x}")
        return tuple(dict.fromkeys(evidence))

    @staticmethod
    def count_37_family_commands(instructions: dict[int, object]) -> int:
        commands: set[int] = set()
        for insn in instructions.values():
            if insn.mnemonic != "push" or len(insn.operands) != 1:
                continue
            operand = insn.operands[0]
            if operand.type != X86_OP_IMM:
                continue
            value = int(operand.imm)
            if value < 0 or value > 0xFFFF:
                continue
            if (value & 0xFF) != 0x37:
                continue
            commands.add(value)
        return len(commands)

    def analyze_provider(
        self,
        te_body: bytes,
        target: int,
        text_ranges: list[tuple[int, int]],
    ) -> ProviderSummary:
        path = self.walk_path(
            te_body,
            target,
            text_ranges,
            max_instructions=MAX_PROVIDER_INSTRUCTIONS,
        )
        cep_calls: list[CepCall] = []
        for call_site, helper in path.calls:
            pushes = self.find_four_argument_pushes(
                te_body,
                call_site,
                helper,
                text_ranges,
            )
            if pushes is None or len(pushes) != 4:
                continue
            if any(push.address not in path.instructions for push in pushes):
                continue
            subcommand = pushes[0].operands[0]
            command = pushes[1].operands[0]
            if (
                subcommand.type != X86_OP_IMM
                or int(subcommand.imm) != 1
                or command.type != X86_OP_IMM
                or int(command.imm) != 0x137
            ):
                continue
            cep_calls.append(
                CepCall(
                    call_site=call_site,
                    helper=helper,
                    pushes_hex=tuple(insn.bytes.hex(" ").upper() for insn in pushes),
                    ia_gt_evidence=self.ia_gt_evidence(
                        path.instructions,
                        call_site,
                    ),
                )
            )
        cep_calls.sort(key=lambda item: item.call_site)
        return ProviderSummary(
            start=target,
            instructions=path.instructions,
            calls=path.calls,
            cep_calls=cep_calls,
            command_37_family_count=self.count_37_family_commands(path.instructions),
        )

    @staticmethod
    def provider_candidates(path: PathSummary) -> list[int]:
        return sorted({target for _, target in path.calls})

    def find_regions(
        self,
        te_body: bytes,
        text_ranges: list[tuple[int, int]],
    ) -> tuple[list[SemanticRegion], list[str]]:
        regions: list[SemanticRegion] = []
        failures: list[str] = []
        provider_cache: dict[int, ProviderSummary | None] = {}

        for gate in self.find_policy_gates(te_body, text_ranges):
            try:
                zero_path = self.walk_path(te_body, gate.zero_entry, text_ranges)
                full_path = self.walk_path(te_body, gate.full_entry, text_ranges)
            except self.base.PatchError as exc:
                failures.append(f"{gate.start:#x}: {exc}")
                continue

            join = self.unique_path_exit(zero_path)
            if join is None:
                failures.append(
                    f"{gate.start:#x}: policy0 branch has no unique terminal join"
                )
                continue
            if join <= gate.zero_entry or join <= gate.full_entry:
                failures.append(f"{gate.start:#x}: invalid join {join:#x}")
                continue

            candidate_targets = sorted(
                set(self.provider_candidates(zero_path))
                | set(self.provider_candidates(full_path))
            )
            matched: list[tuple[ProviderSummary, CepCall]] = []
            for target in candidate_targets:
                if target not in provider_cache:
                    try:
                        provider_cache[target] = self.analyze_provider(
                            te_body,
                            target,
                            text_ranges,
                        )
                    except self.base.PatchError:
                        provider_cache[target] = None
                provider = provider_cache[target]
                if provider is None:
                    continue
                if provider.command_37_family_count < 2:
                    continue
                ia_calls = [
                    call
                    for call in provider.cep_calls
                    if any("policy+0x38" in item for item in call.ia_gt_evidence)
                ]
                if len(ia_calls) != 1:
                    continue
                matched.append((provider, ia_calls[0]))

            unique_matches = {
                (provider.start, call.call_site, call.helper): (provider, call)
                for provider, call in matched
            }
            if len(unique_matches) != 1:
                failures.append(
                    f"{gate.start:#x}: expected one CEP provider, found "
                    f"{len(unique_matches)}"
                )
                continue

            provider, cep_call = next(iter(unique_matches.values()))
            zero_provider_sites = [
                site for site, target in zero_path.calls if target == provider.start
            ]
            full_provider_sites = [
                site for site, target in full_path.calls if target == provider.start
            ]
            block_size = join - gate.start
            if block_size < 4:
                failures.append(f"{gate.start:#x}: policy block is too small")
                continue
            regions.append(
                SemanticRegion(
                    gate=gate,
                    zero_path=zero_path,
                    full_path=full_path,
                    join=join,
                    block_size=block_size,
                    provider=provider,
                    cep_call=cep_call,
                    zero_provider_call_site=(
                        min(zero_provider_sites) if zero_provider_sites else None
                    ),
                    full_provider_call_site=(
                        min(full_provider_sites) if full_provider_sites else None
                    ),
                )
            )

        unique_regions = {
            (
                item.gate.start,
                item.join,
                item.provider.start,
                item.cep_call.call_site,
            ): item
            for item in regions
        }
        return (
            sorted(unique_regions.values(), key=lambda item: item.gate.start),
            failures,
        )
