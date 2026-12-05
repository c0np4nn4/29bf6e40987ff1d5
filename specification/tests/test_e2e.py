import unittest
from model_benchmark import configurations, run_model


class EndToEndTests(unittest.TestCase):
    def test_all_fault_lifecycles_have_expected_outcomes(self):
        for c in configurations('faults'):
            with self.subTest(label=c['label']):
                result = run_model(dict(c, seed=7441))
                counters = result['counters']
                self.assertEqual(result['status'], 'pass')
                self.assertEqual(counters['secret_reconstructions'], 3)
                self.assertEqual(counters['issued'], 40)
                self.assertEqual(counters['exact_share_checks'], 112)
                recoveries = [e for e in result['events'] if e['kind']=='recovery_result']
                expected_calls = 3 if c['fmt']=='snap' or c['scenario']=='mixed' else 6
                successes = [e for e in recoveries if e['success']]
                self.assertEqual(len(successes), expected_calls)
                for e in successes:
                    self.assertLessEqual(e['reads'], 5)
                if c['scenario']=='overbound':
                    self.assertEqual(counters['expected_unavailability_failures'], expected_calls)
                if c['scenario']=='cancel':
                    self.assertTrue(all(e['reads']==3 and e['phase']=='aggregate' for e in successes))
                if c['scenario']=='evaluation':
                    self.assertTrue(all(e['reads']==5 and e['phase']=='localization' for e in successes))
                if c['scenario']=='pending':
                    self.assertEqual(counters['pending_commit_blocks'], 3)
                if c['scenario']=='abort':
                    self.assertEqual(counters['aborted_attempts'], 1)
                if c['scenario']=='defer':
                    self.assertEqual(counters['reissued'], 3)


if __name__ == '__main__':
    unittest.main()
