import contextlib
import copy
import io
import random
import subprocess
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


from ledger import Ledger, Participant
from lifecycle import (sample, admissible_per, admissible_cum, algebraic_per,
                       algebraic_cum, by_name, no_candidate_budget, no_source_charge,
                       no_target_charge)
import recovery
import run_all
import integration


class LedgerRegression(unittest.TestCase):
    def test_nonce_threshold_is_immutable(self):
        for policy in ('cum', 'per'):
            for fmt in ('diff', 'snap'):
                with self.subTest(policy=policy, fmt=fmt):
                    l = Ledger(20, 1, set(), policy, fmt=fmt)
                    self.assertEqual(l.submit(('reserve', 1, l.root, 'n', 'digest', 3, (1,)))[0], 'OK')
                    before = copy.deepcopy((l.disk, l.att, l.root, l.rev))
                    self.assertEqual(l.submit(('reserve', 2, l.root, 'n', 'digest', 10, (2, 3)))[0], 'NONCE_REUSE')
                    self.assertEqual((l.disk, l.att, l.root, l.rev), before)
                    l.crash()
                    l.invariants()
                    self.assertEqual(l.att['n']['O'], {1})

    def test_noncommittee_records_cannot_satisfy_commit(self):
        l = Ledger(8, 1, set())
        _, cert = l.submit(('reserve', 1, l.root, 'n', 'digest', 3, (9,), (11, 12, 13)))
        for i in (11, 12, 13):
            l.deliver('n', i)
            l.ack('n', i)
        for j in (-1, True, 4, 100, 101, 102):
            self.assertFalse(l.release('n', 9, cert, j))
        self.assertEqual(l.submit(('commit', 2, l.root, 'n'))[0], 'RECORDS_MISSING')
        for j in (0, 0, 1):
            self.assertTrue(l.release('n', 9, cert, j))
        self.assertEqual(l.submit(('commit', 2, l.root, 'n'))[0], 'RECORDS_MISSING')
        self.assertTrue(l.release('n', 9, cert, 2))
        self.assertEqual(l.submit(('commit', 2, l.root, 'n'))[0], 'OK')


class ParticipantRegression(unittest.TestCase):
    def person(self):
        p = Participant('s0', 0, 10, 20)
        p.trust_state('s1', 1, 7, 30 + 7 * 40)
        p.trust_state('s2', 2, 7, 50 + 7 * 60)
        return p

    def test_unknown_target_and_wrong_snapshot_are_rejected(self):
        p = self.person()
        before = copy.deepcopy(p.disk)
        self.assertFalse(p.stage('n', 's0', 'unknown', 1, 'snap', 30, 40))
        self.assertFalse(p.stage('n', 's0', 's1', 2, 'snap', 30, 40))
        self.assertFalse(p.stage('n', 's0', 's1', 1, 'snap', 999, 999))
        self.assertFalse(p.stage('n', 's0', 's1', 1, 'diff', 21, 20))
        self.assertEqual(p.disk, before)

    def test_recheck_before_install_rejects_corrupted_staged_token(self):
        p = self.person()
        self.assertTrue(p.stage('n', 's0', 's1', 1, 'diff', 20, 20))
        p.disk['staged']['n'] = ('s0', 's1', 1, 'diff', 21, 20)
        self.assertEqual(p.on_commit('n'), 'INVALID_TOKEN')
        self.assertEqual((p.disk['sid'], p.disk['v'], p.disk['rho'], p.disk['n']), ('s0', 10, 20, 0))

    def test_out_of_order_difference_is_verified_when_source_arrives(self):
        p = self.person()
        self.assertTrue(p.stage('n2', 's1', 's2', 2, 'diff', 21, 20))
        self.assertEqual(p.on_commit('n2'), 'KEPT')
        self.assertTrue(p.stage('n1', 's0', 's1', 1, 'diff', 20, 20))
        self.assertEqual(p.on_commit('n1', crash='after'), 'CRASH')
        self.assertEqual(p.on_commit('n1'), 'KEPT')
        self.assertEqual(p.on_commit('n2'), 'INVALID_TOKEN')
        self.assertEqual(p.disk['n'], 1)
        self.assertTrue(p.stage('n2', 's1', 's2', 2, 'diff', 20, 20))
        self.assertEqual(p.on_commit('n2'), 'OK')
        self.assertEqual((p.disk['sid'], p.disk['n']), ('s2', 2))

    def test_snapshot_skip_and_late_token(self):
        p = self.person()
        self.assertTrue(p.stage('n2', 's1', 's2', 2, 'snap', 50, 60))
        self.assertEqual(p.on_commit('n2', crash='after'), 'CRASH')
        p.on_commit('n2')
        self.assertTrue(p.stage('n1', 's0', 's1', 1, 'snap', 30, 40))
        self.assertEqual(p.on_commit('n1'), 'KEPT')
        self.assertEqual((p.disk['sid'], p.disk['n']), ('s2', 1))

    def test_registered_commitment_is_immutable(self):
        p = self.person()
        with self.assertRaises(ValueError):
            p.trust_state('s1', 1, 7, 999)


class SamplingRegression(unittest.TestCase):
    def states(self, delta=0):
        root = dict(name='s', parent=None, status='init', t=3, fmt=None,
                    D=set(), Pexp=set(), O=set(), delta=delta)
        abort = dict(name='a', parent='s', status='aborted', t=5, fmt='diff',
                     D=set(), Pexp=set(), O={1, 2, 3}, delta=delta)
        return root, abort

    def test_aborted_difference_source_must_pass_equation3(self):
        cfg = list(self.states())
        self.assertTrue(algebraic_per(cfg))
        self.assertFalse(admissible_per(cfg))

    def test_overlap_does_not_replace_delta_in_equation2(self):
        root, abort = self.states(delta=1)
        root['Pexp'] = {1}
        abort.update(fmt='snap', t=2, Pexp={1}, O={1})
        self.assertTrue(algebraic_cum([root, abort]))
        self.assertFalse(admissible_cum([root, abort]))
        self.assertTrue(no_candidate_budget([root, abort]))

    def test_weakened_source_and_incoming_conditions_are_separate(self):
        root, child = self.states()
        child['status'] = 'committed'
        self.assertTrue(no_source_charge([root, child]))
        self.assertFalse(admissible_per([root, child]))
        root['O'] = {1, 2}
        child['O'] = {3}
        self.assertTrue(no_target_charge([root, child]))
        self.assertFalse(admissible_per([root, child]))

    def test_samples_match_generation_and_replay_actual_ledger(self):
        rng = random.Random(9)
        for seed in range(20):
            static = run_all.static_cfg(random.Random(seed), 7, 3, 2)
            self.assertTrue(all(len(s['Pexp']) <= s['delta'] for s in static))
            self.assertTrue(all(s['S'] == s['Q'][:3] for s in static if s['parent'] is not None))
        accepted = {'per': 0, 'cum': 0}
        for _ in range(1000):
            cfg = sample(rng, 7, 3, 2, retained=True)
            bn = by_name(cfg)
            self.assertTrue(all(len(s['Pexp']) <= s['delta'] for s in cfg))
            for s in cfg[1:]:
                self.assertEqual(s['S'], s['Q'][:3])
                self.assertGreaterEqual(len(s['Q']), 5)
            for policy, pred, algebra in (('cum', admissible_cum, algebraic_cum),
                                         ('per', admissible_per, algebraic_per)):
                if not pred(cfg):
                    continue
                self.assertTrue(algebra(cfg))
                accepted[policy] += 1
                ledgers = {}
                for s in cfg[1:]:
                    parent = bn[s['parent']]
                    l = ledgers.setdefault(parent['name'], Ledger(parent['t'], s['delta'], parent['O'], policy))
                    self.assertEqual(l.precheck(s['t'], s['O'], 12), 'OK')
                    if s['status'] == 'interrupted':
                        continue
                    cmd = ('reserve', l.rev + 1, l.root, s['name'], s['name'], s['t'],
                           tuple(sorted(s['O'])), tuple(range(1, 13)), s['fmt'])
                    status, cert = l.submit(cmd)
                    self.assertEqual(status, 'OK')
                    for i in range(1, 13):
                        l.deliver(s['name'], i)
                        l.ack(s['name'], i)
                    for i in s['O']:
                        for j in range(l.nD - l.fD):
                            l.release(s['name'], i, cert, j)
                    kind = 'commit' if s['status'] == 'committed' else 'abort'
                    self.assertEqual(l.submit((kind, l.rev + 1, l.root, s['name']))[0], 'OK')
                    l.invariants()
        self.assertTrue(all(n > 0 for n in accepted.values()))


class HarnessRegression(unittest.TestCase):
    def test_boolean_failure_exits_nonzero(self):
        code = ('import sys,runpy,recovery; recovery.campaign=lambda:(False,[]); '
                'recovery.canceling=lambda:[]; recovery.table10=lambda:(True,[]); '
                'sys.argv=["run_all.py","recovery"]; runpy.run_path("run_all.py",run_name="__main__")')
        p = subprocess.run([sys.executable, '-B', '-c', code], cwd=ROOT, capture_output=True, text=True)
        self.assertIn('recovery: FAIL', p.stdout)
        self.assertNotEqual(p.returncode, 0)

    def test_invalid_command_and_optimized_mode_fail(self):
        for args in (['nonsense'], ['-O', 'schedule']):
            cmd = [sys.executable, '-B']
            if args[0] == '-O':
                cmd += ['-O', str(ROOT / 'run_all.py'), args[1]]
            else:
                cmd += [str(ROOT / 'run_all.py')] + args
            self.assertNotEqual(subprocess.run(cmd, capture_output=True).returncode, 0)

    def test_undetected_wrong_families_fail_campaign(self):
        with patch.object(run_all, 'secrecy_campaign', return_value=(1, 0)), \
             patch.object(run_all, 'unforgeability_campaign', return_value=(1, 0)), \
             patch.object(run_all, 'static_cfg', return_value=[]), \
             patch.object(run_all.Run, 'check_secrecy', return_value=[]), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(run_all.constructive())

    def test_undetected_bad_persistence_fails_campaign(self):
        with patch.object(run_all.ledger, 'fuzz', return_value=(0, 0)), \
             contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(run_all.ledger_checks())

    def test_no_fault_recovery_reads_exactly_kd(self):
        for n, k, f in ((4, 2, 1), (7, 3, 2), (13, 5, 4)):
            for seed in range(20):
                fin, cor, reads, _, _ = recovery.trial(n, k, f, n, n - k, random.Random(seed), n_faulty=0)
                self.assertTrue(fin and cor)
                self.assertEqual(reads, k)

    def test_duplicate_answers_do_not_supply_two_dealers(self):
        rec = {0: (3, 0, 3, True)}
        pair, reads, _, _ = recovery.recover(rec, [('ok', 0), ('ok', 0)], 2, 1, 3, lambda _: 3, [1])
        self.assertIsNone(pair)
        self.assertEqual(reads, 1)

    def test_reconstructed_table10_has_170_successes(self):
        ok, rows = recovery.table10()
        self.assertTrue(ok)
        self.assertEqual(sum(row[2] for row in rows), 170)
        self.assertEqual(sum(row[3] for row in rows), 170)

    def test_integrated_lifecycle(self):
        completed, attempts, restarts, recoveries = integration.campaign(runs=5)
        self.assertEqual(completed, 10)
        self.assertTrue(all(x > 0 for x in (attempts, restarts, recoveries)))


if __name__ == '__main__':
    unittest.main()
