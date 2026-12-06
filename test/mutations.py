#!/usr/bin/env python3
"""Mutation check: disables each safeguard in QShield.h in turn and confirms that a test fails.

Usage (from the repo root):  GTEST_INC=... GTEST_LIB=... python3 test/mutations.py
Each mutation replaces one exact piece of source (the n-th occurrence when given). A mutation whose
source isn't found is reported as NOT FOUND, so a stale list can't pass silently.
"""
import os, subprocess, sys, tempfile, shutil

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SRC = open(os.path.join(ROOT, 'QShield.h')).read()

# Left out as equivalent (no test can tell them apart): ComputorVote's `p.epoch != qpi.epoch()` check, because
# END_EPOCH clears every proposal of the epoch, so an older proposal is never still `used`. It stays as a guard.
#
# name: (original, mutated[, occurrence (1-based)])
MUTS = {
    # pool
    'burn: lifespan off by one':      ('<= (sint64)qpi.epoch() + 1)', '<= (sint64)qpi.epoch())'),
    'pool: oldest lot first':         ('locals.lot.epoch < state.get().lots.get((uint64)locals.oldest).epoch', 'locals.lot.epoch > state.get().lots.get((uint64)locals.oldest).epoch'),
    'incoming: rewards ignored':      ('if (input.amount <= 0 || input.type == TransferType::procedureTransaction\n', 'if (input.amount <= 0\n'),
    # auditors
    'bond: minimum':                  ('if (qpi.invocationReward() < state.get().params.get(QSHIELD_P_MIN_BOND))', 'if (false)'),
    'bond: members excluded':         ('        if (locals.seatOut.seat >= 0)\n        {\n            qpi.transfer(qpi.invocator(), qpi.invocationReward());\n            output.returnCode = QSHIELD_ERR_CONFLICT;', '        if (false)\n        {\n            qpi.transfer(qpi.invocator(), qpi.invocationReward());\n            output.returnCode = QSHIELD_ERR_CONFLICT;'),
    'bond: only free withdrawn':      ('if (input.amount <= 0 || input.amount > locals.a.freeBond)', 'if (input.amount <= 0)'),
    # vaults
    'vault: match share cap':         ('|| input.matchRequested < 0 || input.matchRequested > locals.maxMatch', '|| input.matchRequested < 0'),
    'vault: negative match':          ('|| input.matchRequested < 0 || input.matchRequested > locals.maxMatch', '|| input.matchRequested > locals.maxMatch'),
    'vault: source hash required':    ('            || input.sourceHash == NULL_ID\n', ''),
    'vault: deadline bound':          ('|| (sint64)input.deadlineEpochs > state.get().params.get(QSHIELD_P_MAX_DEADLINE))', ')'),
    'vault: amount bound':            ('|| qpi.invocationReward() > QSHIELD_MAX_QU\n', '\n'),
    'vault: registered auditor':      ('if (locals.audOut.index < 0 || input.auditor == qpi.invocator() || locals.seatOut.seat >= 0)', 'if (input.auditor == qpi.invocator() || locals.seatOut.seat >= 0)'),
    'vault: no self-audit':           ('if (locals.audOut.index < 0 || input.auditor == qpi.invocator() || locals.seatOut.seat >= 0)', 'if (locals.audOut.index < 0 || locals.seatOut.seat >= 0)'),
    'vault: slot keep period':        ('                    && (uint32)locals.v.closedEpoch + QSHIELD_REUSE_EPOCHS <= (uint32)qpi.epoch()))', '))'),
    'cancel: team only':              ('if (!(locals.v.team == qpi.invocator()))', 'if (false)'),
    'cancel: before engagement':      ('if (locals.v.status != QSHIELD_VAULT_OPEN && locals.v.status != QSHIELD_VAULT_APPROVED)', 'if (false)'),
    'accept: named auditor':          ('if (!(locals.v.auditor == qpi.invocator()) || locals.v.status == QSHIELD_VAULT_FREE)', 'if (locals.v.status == QSHIELD_VAULT_FREE)', 1),
    'accept: approved only':          ('if (locals.v.status != QSHIELD_VAULT_APPROVED)', 'if (false)'),
    'accept: bond covers':            ('if (locals.a.freeBond < locals.bond)', 'if (false)'),
    'accept: no council member':      ('        if (locals.seatOut.seat >= 0)\n        {\n            output.returnCode = QSHIELD_ERR_CONFLICT;', '        if (false)\n        {\n            output.returnCode = QSHIELD_ERR_CONFLICT;'),
    'report: named auditor':          ('if (!(locals.v.auditor == qpi.invocator()) || locals.v.status == QSHIELD_VAULT_FREE)', 'if (locals.v.status == QSHIELD_VAULT_FREE)', 2),
    'report: deadline':               ('if (locals.v.status != QSHIELD_VAULT_ENGAGED || qpi.epoch() > locals.v.deadlineEpoch)', 'if (locals.v.status != QSHIELD_VAULT_ENGAGED)'),
    'report: hashes required':        ('if (input.reportHash == NULL_ID || input.finalHash == NULL_ID)', 'if (false)'),
    'expire: after deadline':         ('if (locals.v.status != QSHIELD_VAULT_ENGAGED || qpi.epoch() <= locals.v.deadlineEpoch)', 'if (locals.v.status != QSHIELD_VAULT_ENGAGED)'),
    'match: reserve floor':           ('locals.available = locals.totalOut.total - state.get().params.get(QSHIELD_P_FLOOR);', 'locals.available = locals.totalOut.total;'),
    'match: owed bounties first':     ('                    locals.available -= state.get().claims.get(locals.i).owed;\n', ''),
    'match: limited to available':    ('            if (locals.amount > locals.available)\n', '            if (false)\n'),
    'slash: on rejection':            ('locals.a.freeBond += locals.v.lockedBond - locals.slash;', 'locals.a.freeBond += locals.v.lockedBond;', 1),
    'slash: on expiry':               ('locals.a.freeBond += locals.v.lockedBond - locals.slash;', 'locals.a.freeBond += locals.v.lockedBond;', 2),
    'audit: fee to operations':       ('locals.fee = (sint64)div((uint64)locals.amount * (uint64)state.get().params.get(QSHIELD_P_AUDITOR_FEE_PCT), 100ULL);', 'locals.fee = 0;'),
    'audit: upfront share':           ('locals.payIn.amount = (sint64)div((uint64)locals.total * (uint64)state.get().params.get(QSHIELD_P_UPFRONT_PCT), 100ULL);', 'locals.payIn.amount = 0;'),
    'audit: pool share of payments':  ('locals.v.poolShareBps = div((uint64)locals.v.poolFunds * 10000ULL, (uint64)locals.total);', 'locals.v.poolShareBps = 0;'),
    'coverage: level 3 independent':  ('if (locals.c.level >= 2 && !(locals.c.lastAuditor == input.auditor))', 'if (locals.c.level >= 2)'),
    'coverage: pending uses cap 1':   ('if (locals.c.pending || locals.c.level == 1)', 'if (locals.c.level == 1)'),
    'coverage: re-audit restores':    ('                    locals.c.pending = 0;\n', ''),
    'action: link needs index':       ('if (input.contractIndex == 0 || locals.byHashOut.index < 0)', 'if (locals.byHashOut.index < 0)'),
    'action: link unlinks other':     ('            locals.cov.contractIndex = 0;\n', ''),
    'action: upgrade to same code':   ('            if (locals.cov.sourceHash == locals.c.hashA)\n            {\n                return;', '            if (false)\n            {\n                return;'),
    'action: core review keeps level':('            if (locals.cov.level < 1)\n', '            if (true)\n'),
    # claims
    'claim: deposit required':        ('if (input.reportHash == NULL_ID || qpi.invocationReward() < locals.deposit)', 'if (input.reportHash == NULL_ID)'),
    'claim: members excluded':        ('        if (locals.seatOut.seat >= 0)\n        {\n            if (qpi.invocationReward() > 0)', '        if (false)\n        {\n            if (qpi.invocationReward() > 0)'),
    'claim: lowest severity':         ('if (locals.sev < locals.minSev)', 'if (locals.sev > locals.minSev)'),
    'claim: council cap':             ('if (locals.cl.payout > state.get().params.get(QSHIELD_P_COUNCIL_CAP))', 'if (false)'),
    'claim: deposit kept on reject':  ('                state.mut().opsBalance += locals.cl.deposit;\n', ''),
    'claim: deposit refunded':        ('            if (locals.cl.deposit > 0)\n            {\n                qpi.transfer(locals.cl.claimant, locals.cl.deposit);', '            if (false)\n            {\n                qpi.transfer(locals.cl.claimant, locals.cl.deposit);'),
    'claim: owed tracked':            ('        locals.cl.owed -= locals.takeOut.taken;\n', ''),
    'claim: collect only owed':       ('if (locals.cl.status != QSHIELD_CLAIM_PAID || locals.cl.owed <= 0)', 'if (locals.cl.status != QSHIELD_CLAIM_PAID)'),
    # council
    'vote: severity required':        ('if (locals.c.kind == QSHIELD_CASE_CLAIM && input.approve && (input.severity < 1 || input.severity > 4))', 'if (false)'),
    'vote: own vault':                ('if (locals.v.team == qpi.invocator() || locals.v.auditor == qpi.invocator())', 'if (false)'),
    'vote: own claim':                ('            if (locals.cl.claimant == qpi.invocator())\n', '            if (false)\n'),
    'vote: recused excluded':         ('        if (locals.c.recusedMask & locals.bitMask)\n', '        if (false)\n'),
    'vote: fee once':                 ('if (locals.firstVote && locals.fee > 0', 'if (locals.fee > 0'),
    'vote: fee from operations':      ('&& state.get().opsBalance >= locals.fee)', ')'),
    'case: strict majority':          ('if (locals.yes * 2 > locals.eligible)', 'if (locals.yes * 2 >= locals.eligible)'),
    'case: early rejection':          ('else if (locals.no * 2 >= locals.eligible)', 'else if (locals.no * 2 > locals.eligible)'),
    'case: recusals not counted':     ('&& !((locals.c.recusedMask >> locals.i) & 1)', ''),
    'recuse: withdraws vote':         ('        locals.c.recusedMask = (uint8)(locals.c.recusedMask | locals.bitMask);\n        locals.c.yesMask = (uint8)(locals.c.yesMask & ~locals.bitMask);\n', '        locals.c.recusedMask = (uint8)(locals.c.recusedMask | locals.bitMask);\n'),
    'action: council only':           ('if (locals.seatOut.seat < 0)\n        {\n            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;', 'if (false)\n        {\n            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;', 3),
    'vote: council only':             ('if (locals.seatOut.seat < 0)\n        {\n            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;', 'if (false)\n        {\n            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;', 1),
    # computor governance
    'gov: quorum':                    ('if (locals.total >= QUORUM && (uint32)locals.p.yes * 2 > locals.total)', 'if ((uint32)locals.p.yes * 2 > locals.total)'),
    'gov: yes majority':              ('if (locals.total >= QUORUM && (uint32)locals.p.yes * 2 > locals.total)', 'if (locals.total >= QUORUM)'),
    'gov: computors propose':         ('if (locals.compOut.index < 0)\n        {\n            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;', 'if (false)\n        {\n            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;', 1),
    'gov: computors vote':            ('if (locals.compOut.index < 0)\n        {\n            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;', 'if (false)\n        {\n            output.returnCode = QSHIELD_ERR_NOT_AUTHORIZED;', 2),
    'gov: one proposal per computor': ('if (locals.p.used && locals.p.epoch == qpi.epoch() && (sint64)locals.p.proposer == locals.compOut.index)', 'if (false)'),
    'gov: vote change counted':       ('        if (locals.prev == 1)\n        {\n            locals.p.yes -= 1;\n        }\n', ''),
    'gov: seat range':                ('if (input.index >= QSHIELD_COUNCIL_SEATS || (locals.seatOut.seat >= 0 && (uint32)locals.seatOut.seat != input.index))', 'if (locals.seatOut.seat >= 0 && (uint32)locals.seatOut.seat != input.index)'),
    'gov: no double seat':            ('if (input.index >= QSHIELD_COUNCIL_SEATS || (locals.seatOut.seat >= 0 && (uint32)locals.seatOut.seat != input.index))', 'if (input.index >= QSHIELD_COUNCIL_SEATS)'),
    'gov: no double seat at apply':   ('if (locals.p.index >= QSHIELD_COUNCIL_SEATS || (locals.seatOut.seat >= 0 && (uint32)locals.seatOut.seat != locals.p.index))', 'if (locals.p.index >= QSHIELD_COUNCIL_SEATS)'),
    'gov: seat change clears votes':  ('                    locals.c.yesMask = (uint8)(locals.c.yesMask & ~locals.bitMask);\n                    locals.c.noMask', '                    locals.c.noMask'),
    'gov: smaller council decides':   ('                    locals.checkIn.caseIndex = locals.i;\n                    CALL(CheckCase, locals.checkIn, locals.checkOut);\n', ''),
    'gov: escalated claims only':     ('if (input.index >= QSHIELD_MAX_CLAIMS || state.get().claims.get(input.index).status != QSHIELD_CLAIM_ESCALATED)', 'if (input.index >= QSHIELD_MAX_CLAIMS)'),
    'gov: unknown kind':              ('        else\n        {\n            output.returnCode = QSHIELD_ERR_INVALID;\n            return;\n        }\n        locals.slot = -1;', '        locals.slot = -1;'),
    'bounds: lifespan':               ('output.ok = (input.value >= 4 && input.value <= 104);', 'output.ok = true;'),
    'bounds: match share':            ('            output.ok = (input.value <= 50);\n        }\n        else if (input.param == QSHIELD_P_BOND_PCT', '            output.ok = true;\n        }\n        else if (input.param == QSHIELD_P_BOND_PCT'),
    'bounds: percentages':            ('            output.ok = (input.value <= 100);\n', '            output.ok = true;\n'),
    'bounds: upfront':                ('            output.ok = (input.value <= 50);\n        }\n        else if (input.param == QSHIELD_P_AUDITOR_FEE_PCT', '            output.ok = true;\n        }\n        else if (input.param == QSHIELD_P_AUDITOR_FEE_PCT'),
    'bounds: auditor fee':            ('output.ok = (input.value <= 3);', 'output.ok = true;'),
    'bounds: deadline':               ('output.ok = (input.value >= 1 && input.value <= 52);', 'output.ok = true;'),
    'bounds: amounts':                ('output.ok = (input.value <= QSHIELD_MAX_QU);', 'output.ok = true;'),
    'bounds: negative':               ('if (input.value < 0 || input.param >= QSHIELD_PARAM_COUNT)', 'if (input.param >= QSHIELD_PARAM_COUNT)'),
    'bounds: unknown parameter':      ('if (input.value < 0 || input.param >= QSHIELD_PARAM_COUNT)', 'if (input.value < 0)'),
}

def replace_nth(text, old, new, n):
    idx = -1
    for _ in range(n):
        idx = text.find(old, idx + 1)
        if idx < 0:
            return None
    return text[:idx] + new + text[idx + len(old):]

def main():
    inc = os.environ.get('GTEST_INC'); lib = os.environ.get('GTEST_LIB')
    work = tempfile.mkdtemp(prefix='qshield_mut_')
    os.makedirs(os.path.join(work, 'test'))
    shutil.copy(os.path.join(ROOT, 'test', 'mock_qpi.h'), os.path.join(work, 'test'))
    shutil.copy(os.path.join(ROOT, 'test', 'qshield_mock_test.cpp'), os.path.join(work, 'test'))
    only = set(sys.argv[1:])
    caught = 0; total = 0; problems = 0
    for name, m in MUTS.items():
        if only and name not in only:
            continue
        old, new = m[0], m[1]; n = m[2] if len(m) > 2 else 1
        if len(m) == 2 and SRC.count(old) != 1:
            print(f'NOT FOUND (or ambiguous: {SRC.count(old)}): {name}', flush=True); problems += 1; continue
        mutated = replace_nth(SRC, old, new, n)
        if mutated is None:
            print(f'NOT FOUND: {name}', flush=True); problems += 1; continue
        open(os.path.join(work, 'QShield.h'), 'w').write(mutated)
        cmd = ['g++', '-std=c++20', '-O1', '-w', '-Dprotected=public']
        if inc: cmd += ['-I', inc]
        cmd += [os.path.join(work, 'test', 'qshield_mock_test.cpp')]
        if lib: cmd += ['-L', lib]
        cmd += ['-lgtest_main', '-lgtest', '-lpthread', '-o', os.path.join(work, 't')]
        b = subprocess.run(cmd, capture_output=True, text=True)
        total += 1
        if b.returncode != 0:
            print(f'BUILD FAIL: {name}\n{b.stderr[:500]}', flush=True); problems += 1; continue
        r = subprocess.run([os.path.join(work, 't'), '--gtest_brief=1'], capture_output=True, text=True)
        failed = [l.split('] ')[1].split(' (')[0] for l in r.stdout.splitlines() if l.startswith('[  FAILED  ]') and '.' in l]
        if r.returncode != 0:
            caught += 1
            print(f'CAUGHT by {", ".join(sorted(set(failed))[:4]) or "a crash"}: {name}', flush=True)
        else:
            print(f'NOT CAUGHT: {name}', flush=True); problems += 1
    print(f'\n{caught}/{total} mutations caught, {problems} problem(s)')
    shutil.rmtree(work)
    sys.exit(1 if problems else 0)

if __name__ == '__main__':
    main()
