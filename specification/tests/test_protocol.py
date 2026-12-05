import copy
from dataclasses import replace
import random
import unittest
from field import P, bev
from ledger import Ledger, Participant
from protocol import Registry, GenerationComplaints, catch_up, verified_combine, reconstruct
from accountability import (Archive, Merkle, digest, trace, evaluation_dispute,
                            plaintext_dispute, availability_dispute)


class ProtocolTests(unittest.TestCase):
    def test_explicit_none_format_uses_default_even_after_replay(self):
        for fmt in ('diff', 'snap'):
            l = Ledger(4, 1, set(), fmt=fmt)
            self.assertEqual(l.submit(('reserve', 1, l.root, 'n', 'd', 4, (1, 2), None, None))[0], 'OK')
            l.crash()
            self.assertEqual(l.att['n']['fmt'], fmt)
            self.assertEqual(l.charged(), frozenset((1, 2)) if fmt == 'diff' else frozenset())
            self.assertEqual(l.submit(('abort', 2, l.root, 'n'))[0], 'OK')
            expected = 'SOURCE_REFUSED' if fmt == 'diff' else 'OK'
            self.assertEqual(l.submit(('reserve', 3, l.root, 'next', 'd2', 4, (3,), None, None))[0], expected)

    def test_horner_against_independent_power_sum(self):
        rng = random.Random(77)
        for k in (1, 2, 5):
            for t in (1, 3, 128, 160):
                B = [[rng.randrange(P) for _ in range(t)] for _ in range(k)]
                for z, x in ((0, 0), (0, 12), (13, 1280), (P-1, P-1)):
                    want = sum(B[a][b]*pow(z, a, P)*pow(x, b, P) for a in range(k) for b in range(t)) % P
                    self.assertEqual(bev(B, z, x), want)

    def test_commit_requires_service_set_and_immutable_binding(self):
        l = Ledger(8, 1, set())
        l.submit(('reserve', 1, l.root, 'n', 'd', 3, ()))
        self.assertEqual(l.submit(('commit', 2, l.root, 'n'))[0], 'TOO_FEW_SERVED')
        l = Ledger(8, 1, set())
        l.submit(('reserve', 1, l.root, 'n', 'd', 3, (), (1, 2, 3)))
        self.assertEqual(l.submit(('reserve', 2, l.root, 'n', 'd', 3, (), (4, 5, 6)))[0], 'NONCE_REUSE')
        for cmd in (('unknown', 2, l.root, 'n'), ('reserve', 2, l.root, 'x'), ('defer', 2, l.root, 'n')):
            self.assertEqual(l.submit(cmd)[0], 'INVALID_COMMAND')

    def test_abort_erasure_replay_and_nonce_binding(self):
        p = Participant('s0', 0, 10, 20)
        p.trust_state('s1', 1, 7, 30+7*40)
        self.assertTrue(p.stage('n', 's0', 's1', 1, 'diff', 20, 20))
        self.assertFalse(p.stage('n', 's9', 's1', 1, 'snap', 30, 40))
        self.assertEqual(p.on_abort('n'), 'ABORTED')
        p.disk = copy.deepcopy(p.disk)
        self.assertFalse(p.stage('n', 's0', 's1', 1, 'diff', 20, 20))
        self.assertEqual(p.on_commit('n'), 'ABORTED')
        self.assertEqual(p.disk['staged'], {})
        self.assertEqual(p.disk['n'], 0)

    def test_pending_registry_commit_expiry_and_fresh_key(self):
        r = Registry('s0')
        self.assertEqual(r.begin(0, 'k', 's0', 10), 'UNAUTHORIZED')
        self.assertEqual(r.begin(4, 'k', 's0', 10), 'OK')
        self.assertEqual(r.begin(5, 'k', 's0', 10), 'REFUSED')
        l = Ledger(8, 1, set(), registry=r, source='s0')
        l.submit(('reserve', 1, l.root, 'n', 'd', 3, (), (1, 2, 3)))
        for i in (1, 2, 3):
            l.deliver('n', i)
            l.ack('n', i)
        self.assertEqual(l.submit(('commit', 2, l.root, 'n'))[0], 'ISSUANCE_PENDING')
        self.assertEqual(r.finish(4, 's0', (10, 20), 7, 0), 'INVALID_SHARE')
        r.tick(10)
        self.assertFalse(r.has_pending('s0'))
        self.assertEqual(l.submit(('commit', 2, l.root, 'n'))[0], 'OK')
        r.advance('s1')
        self.assertEqual(r.begin(4, 'k', 's1', 20), 'REFUSED')
        self.assertEqual(r.begin(4, 'new', 's1', 20), 'OK')
        self.assertEqual(r.finish(4, 's1', (10, 20), 7, 150), 'OK')
        self.assertEqual(r.begin(4, 'newer', 's1', 20, authenticated=False, reissue=True), 'UNAUTHORIZED')
        self.assertEqual(r.begin(4, 'newer', 's1', 20, reissue=True), 'OK')
        r.tick(20)
        self.assertEqual(r.entries[4]['status'], 'issued')
        self.assertEqual(r.entries[4]['key'], 'new')
        self.assertNotIn('pair', r.entries[4])

    def test_distinct_verified_partials_and_reconstruction(self):
        alpha, i = 13, 2
        A, M = [[17, 5], [3, 0]], [[19, 11], [7, 0]]
        C = [[(a+alpha*m)%P for a, m in zip(ar, mr)] for ar, mr in zip(A, M)]
        parts = [(j, bev(A, j+1, i), bev(M, j+1, i)) for j in range(4)]
        expected = lambda j: bev(C, j+1, i)
        self.assertEqual(verified_combine([(99, 0, 0), parts[0], parts[0], parts[1]], 2, 4,
                                         alpha, expected, bev(C, 0, i)), (27, 41))
        with self.assertRaises(ValueError):
            verified_combine([parts[0], parts[0]], 2, 4, alpha, expected, bev(C, 0, i))
        shares = [(j, bev(A, 0, j), bev(M, 0, j)) for j in (1, 2)]
        self.assertEqual(reconstruct([(0, 17, 19), (1, 0, 0)] + shares, 2, C, alpha), (17, 19))
        with self.assertRaises(ValueError):
            reconstruct(shares[:1]*3, 2, C, alpha)

    def test_mixed_catch_up_skips_snapshot_prefix_and_aborts(self):
        for formats, expected in [(('diff', 'snap', 'diff'), ['s2', 's3']),
                                  (('snap', 'diff', 'snap'), ['s3']),
                                  (('diff', 'diff', 'diff'), ['s1', 's2', 's3'])]:
            p = Participant('s0', 0, 10, 20)
            chain = []
            for e, fmt in enumerate(formats, 1):
                p.trust_state(f's{e}', e, 7, 10+e*10+7*(20+e*10))
                chain.append(dict(name=f's{e}', parent=f's{e-1}', epoch=e, fmt=fmt, status='committed'))
            chain.insert(1, dict(name='abort', parent='s0', epoch=1, fmt='snap', status='aborted'))
            calls = []
            def fetch(a):
                calls.append(a['name'])
                e = a['epoch']
                return (10, 10) if a['fmt'] == 'diff' else (10+e*10, 20+e*10)
            self.assertEqual(catch_up(p, chain, fetch), expected)
            self.assertEqual(calls, expected)
            self.assertEqual((p.disk['v'], p.disk['rho']), (40, 50))
            self.assertEqual(catch_up(p, chain, fetch), [])

    def test_generation_complaints(self):
        c = GenerationComplaints(7, 2, 3, 10)
        c.complain_missing(0, 2)
        self.assertTrue(c.answer(0, 2, 'ciphertext-only', True, 10))
        c.complain_missing(1, 2)
        self.assertFalse(c.answer(1, 2, 'late', True, 11))
        self.assertEqual(c.complain_invalid(2, False, False), 'VOID')
        self.assertEqual(c.complain_invalid(2, True, True), 'VOID')
        self.assertEqual(c.complain_invalid(3, True, False), 'DISQUALIFIED')
        self.assertEqual(c.close(11), ([0, 2, 4, 5, 6], [0, 2, 4]))
        with self.assertRaises(ValueError):
            c.answer(1, 2, 'too-late', True, 12)
        c = GenerationComplaints(4, 1, 2, 10)
        c.public_check(0, False)
        c.public_check(1, False)
        self.assertEqual(c.close(11), ([], []))


class AccountabilityTests(unittest.TestCase):
    def setup_record(self, bad_open=False, pop=True):
        l = Ledger(8, 1, set())
        _, cert = l.submit(('reserve', 1, l.root, 'n', 'd', 3, (9,), (1, 2, 3)))
        a = Archive(4)
        a.bind('s0', 'n', 'diff', ['row']*4)
        records = [a.issue('s0', 'n', 'diff', j, 9, 'row', 10, 20, 151 if bad_open else 150, pop) for j in range(4)]
        for r in records[:3]:
            self.assertTrue(a.admit(l, cert, r))
        for i in (1, 2, 3):
            l.deliver('n', i)
            l.ack('n', i)
        self.assertEqual(l.submit(('commit', 2, l.root, 'n'))[0], 'OK')
        a.freeze(l, 'n')
        return l, cert, a, records

    def test_merkle_all_lengths_tampering_and_index_binding(self):
        for n in (1, 2, 3, 5, 128, 161):
            t = Merkle(list(range(n)))
            for i in range(n):
                self.assertTrue(Merkle.verify(t.root, n, i, i, t.proof(i)))
                self.assertFalse(Merkle.verify(t.root, n, i, i+1, t.proof(i)))
                self.assertFalse(Merkle.verify(t.root, n, i, i, t.proof(i)+['00'*32]))

    def test_frozen_admission_binding_key_rotation_and_availability(self):
        l, cert, a, rs = self.setup_record()
        r = rs[0]
        opening = a.opening(r)
        a.rotate(0)
        self.assertTrue(a.anchored(r, opening))
        self.assertFalse(a.admit(l, cert, rs[3]))
        self.assertFalse(a.anchored(replace(r, recipient=10), opening))
        self.assertFalse(a.admit(l, cert, replace(r, fmt='snap')))
        self.assertEqual(availability_dispute(a, 'n', 9, 0, {9}, 10, (r, opening), 10), 'RESOLVED_SERVICE_FEE')
        self.assertEqual(availability_dispute(a, 'n', 9, 0, {9}, 10, (r, opening), 11, now=11), 'NONRESPONSE_AFTER_DEADLINE')
        self.assertEqual(availability_dispute(a, 'n', 10, 0, {9}, 10), 'INADMISSIBLE')
        l2 = Ledger(8, 1, set())
        _, c2 = l2.submit(('reserve', 1, l2.root, 'x', 'd', 3, (9,), (1, 2, 3)))
        a.bind('s1', 'x', 'snap', ['newrow']*4)
        stale = a.issue('s1', 'x', 'snap', 0, 9, 'newrow', 1, 2, 15)
        a.rotate(0)
        self.assertFalse(a.admit(l2, c2, stale))
        wrong_ad = a.issue('s0', 'x', 'snap', 0, 9, 'newrow', 1, 2, 15)
        self.assertFalse(a.admit(l2, c2, wrong_ad))

    def test_plaintext_dispute_outcomes(self):
        for bad, pop, verdict in [(False, True, 'CLAIMANT_LOSES'), (True, True, 'DEALER_LOSES'),
                                  (False, False, 'DEALER_LOSES')]:
            _, _, a, rs = self.setup_record(bad, pop)
            r = rs[0]
            self.assertEqual(plaintext_dispute(a, r, a.opening(r), 7, (10, 20), True), verdict)
            if pop:
                self.assertEqual(plaintext_dispute(a, r, a.opening(r), 7, (99, 20), True), 'CLAIMANT_LOSES')
                self.assertEqual(plaintext_dispute(a, r, a.opening(r), 7, (10, 20), False), 'CLAIMANT_LOSES')

    def test_bisection_honest_parties_and_equal_roots(self):
        for T in (1, 2, 3, 5, 128, 160):
            row, i = list(range(1, T+1)), 11
            honest = trace(row, i)
            for pivot in (1, T):
                bad = honest[:pivot] + [(v+1)%P for v in honest[pivot:]]
                for d, c, E, loser in [(bad, honest, bad[-1], 'dealer'),
                                      (honest, bad, honest[-1], 'claimant')]:
                    result = evaluation_dispute(row, i, E, d, c, digest(row))
                    self.assertEqual(result['losers'], [loser])
                    self.assertLessEqual(result['rounds'], (T-1).bit_length())
            same = evaluation_dispute(row, i, honest[-1], honest, honest, digest(row))
            self.assertEqual(same['losers'], ['claimant'])
            self.assertEqual(same['status'], 'ENDPOINT')
        row = [1, 2, 3]
        h = trace(row, 11)
        a, b = h[:], h[:]
        a[-1] = (a[-1]+1)%P
        b[-1] = (b[-1]+2)%P
        self.assertEqual(evaluation_dispute(row, 11, a[-1], a, b, digest(row))['losers'], ['dealer', 'claimant'])


if __name__ == '__main__':
    unittest.main()
