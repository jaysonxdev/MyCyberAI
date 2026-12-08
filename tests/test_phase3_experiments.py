"""Phase 3 stage 3: Experiment Planning (offline; synthetic data; nothing is executed, scanned or contacted)."""
import copy
import ipaddress
import json
import re
import socket
import time
import unittest
from unittest import mock

from mycyberai.phase3 import experiments as ex

GOLDEN = {  # template -> (plan_hash, dataset_hash, report_hash) for seed 7 and default arguments. A change here is a change in reproducibility.
    'scan_alert_threshold': ('c85eb1dc8765acb7632aba821b3b3e549b8c85fcc5fe5da3ae114e610eea89bc', 'b23602219431ca652a65613661be4303ee94da52f510ac06ce38a888aff25c2e',
                             '987fe7b1becc7fdd28b96d36130424c6eceed1a19ef293fdfd71f51f6e63ce71'),
    'lockout_limit': ('1e941cb272ba4e0de3cd86898b11e9ee62616c04dd0002a3e9d48820669b22db', 'b6cce4bd2e350ea162d44dd6f6b51cfb2b37fcb53bc9c83481f5f2d18d0580ca',
                      'cf55434c03586e20298143e4c26dd75b025dbe2a56f897ce494c4bc8ffbbaa42'),
    'marker_rule_specificity': ('5ba331031265ae520f08a039ddc30890000499a848d65de29efe5d5b2b89486e', 'dcec9fef56b5ea1aa164057d317f6f7f69f3276b4aa2ffc3386c8bfefd28e7c8',
                                '1fa720e1b485abbc40989dd0facbc758c46763834090042117ff34e29adbb1c8'),
}
TEMPLATES = tuple(ex.TEMPLATES)
DOC_NETS = [ipaddress.ip_network(n) for n in ('192.0.2.0/24', '198.51.100.0/24', '203.0.113.0/24', '2001:db8::/32')]
COMMANDS = re.compile(r'\b(?:nmap|ncat|netcat|ssh|adb|msfconsole|metasploit|sqlmap|hydra|curl|wget|powershell|cmd\.exe|bash|sudo|masscan|nikto|kali)\b', re.I)
IPV4 = re.compile(r'\b(?:\d{1,3}\.){3}\d{1,3}\b')


def string_values(node, skip=()):
    if isinstance(node, str):
        yield node
    elif isinstance(node, dict):
        for key, value in node.items():
            if key not in skip:
                yield from string_values(value, skip)
    elif isinstance(node, (list, tuple)):
        for value in node:
            yield from string_values(value, skip)


class ReproducibilityTests(unittest.TestCase):
    def test_same_arguments_give_byte_identical_json_and_markdown(self):
        for template in TEMPLATES:
            a = ex.build_report(template, 123, 300, target='192.0.2.10', notes='note')
            b = ex.build_report(template, 123, 300, target='192.0.2.10', notes='note')
            with self.subTest(template):
                self.assertEqual(ex.as_json(a), ex.as_json(b))
                self.assertEqual(a['markdown'], b['markdown'])
                self.assertEqual(a['plan']['plan_hash'], b['plan']['plan_hash'])
                self.assertEqual(a['report']['report_hash'], b['report']['report_hash'])

    def test_golden_hashes_are_pinned(self):
        for template, (plan, dataset, report) in GOLDEN.items():
            built = ex.build_report(template, 7)
            with self.subTest(template):
                self.assertEqual(built['plan']['plan_hash'], plan)
                self.assertEqual(built['report']['dataset']['dataset_hash'], dataset)
                self.assertEqual(built['report']['report_hash'], report)

    def test_a_different_seed_or_parameter_changes_the_hashes(self):
        for template in TEMPLATES:
            base = ex.build_report(template, 1)
            for other in (ex.build_report(template, 2), ex.build_report(template, 1, 401), ex.build_report(template, 1, values=[ex.TEMPLATES[template]['independent']['min']]),
                          ex.build_report(template, 1, target='192.0.2.1'), ex.build_report(template, 1, notes='x')):
                with self.subTest(template):
                    self.assertNotEqual(base['plan']['plan_hash'], other['plan']['plan_hash'])
                    self.assertNotEqual(base['report']['report_hash'], other['report']['report_hash'])
            self.assertNotEqual(base['report']['dataset']['dataset_hash'], ex.build_report(template, 2)['report']['dataset']['dataset_hash'])

    def test_a_modified_plan_is_not_run(self):
        plan = ex.build_plan('scan_alert_threshold', 5)
        for mutate in (lambda p: p['dataset_spec'].__setitem__('seed', 6), lambda p: p['variables']['independent'].__setitem__('values', [1]),
                       lambda p: p['target'].__setitem__('value', '8.8.8.8'), lambda p: p.__setitem__('template', 'nope'), lambda p: p.__setitem__('plan_hash', '0' * 64),
                       lambda p: p['execution'].__setitem__('enabled', True)):
            forged = copy.deepcopy(plan)
            mutate(forged)
            with self.subTest(), self.assertRaises(ValueError):
                ex.run_plan(forged)
        for bad in (None, [], 'x', {}):
            with self.assertRaises(ValueError):
                ex.run_plan(bad)
        self.assertEqual(ex.run_plan(plan), ex.run_plan(copy.deepcopy(plan)))

    def test_hash_does_not_depend_on_wall_clock_or_dict_order(self):
        with mock.patch.object(time, 'time', side_effect=AssertionError('clock used')):
            self.assertEqual(ex.build_report('lockout_limit', 3)['plan']['plan_hash'], ex.build_report('lockout_limit', 3)['plan']['plan_hash'])
        plan = ex.build_plan('lockout_limit', 3)
        shuffled = dict(reversed(list(plan.items())))
        self.assertEqual(ex.run_plan(shuffled)['report_hash'], ex.run_plan(plan)['report_hash'])


class ValidationTests(unittest.TestCase):
    def test_bad_template_seed_records_and_values_are_refused(self):
        bad = [dict(template='../x'), dict(template=None), dict(template=5), dict(template='scan_alert_threshold', seed=-1), dict(template='scan_alert_threshold', seed=2 ** 32),
               dict(template='scan_alert_threshold', seed=1.5), dict(template='scan_alert_threshold', seed='1'), dict(template='scan_alert_threshold', seed=True),
               dict(template='scan_alert_threshold', records=49), dict(template='scan_alert_threshold', records=2001), dict(template='scan_alert_threshold', records=100.0),
               dict(template='scan_alert_threshold', values=[]), dict(template='scan_alert_threshold', values=list(range(5, 12))), dict(template='scan_alert_threshold', values=[5, 5]),
               dict(template='scan_alert_threshold', values=[1]), dict(template='scan_alert_threshold', values=[201]), dict(template='scan_alert_threshold', values=[True]),
               dict(template='scan_alert_threshold', values=['5']), dict(template='scan_alert_threshold', values='5'), dict(template='marker_rule_specificity', values=[4]),
               dict(template='lockout_limit', values=[0])]
        for kwargs in bad:
            with self.subTest(kwargs), self.assertRaises(ValueError):
                ex.build_plan(**kwargs)

    def test_limits_are_inclusive(self):
        for template in TEMPLATES:
            spec = ex.TEMPLATES[template]['independent']
            for seed in (0, ex.MAX_SEED):
                for records in (ex.MIN_RECORDS, ex.MAX_RECORDS):
                    plan = ex.build_plan(template, seed, records, values=[spec['min'], spec['max']])
                    self.assertEqual(plan['dataset_spec']['records'], records)

    def test_largest_run_is_fast_enough_not_to_be_a_dos(self):
        start = time.thread_time()  # CPU time of this thread: same 10 s bound, not distorted by waiting for the GIL
        for template in TEMPLATES:
            ex.build_report(template, 1, ex.MAX_RECORDS, values=list(range(ex.TEMPLATES[template]['independent']['min'], ex.TEMPLATES[template]['independent']['min'] + 3)))
        self.assertLess(time.thread_time() - start, 10)


class TargetTests(unittest.TestCase):
    def test_synthetic_labels_and_documentation_addresses_are_accepted(self):
        for target, kind in (('synthetic-lab-network', 'synthetic_label'), ('synthetic-a', 'synthetic_label'), ('192.0.2.10', 'documentation_address'),
                             ('198.51.100.7', 'documentation_address'), ('203.0.113.9', 'documentation_address'), ('2001:db8::1', 'documentation_address')):
            with self.subTest(target):
                plan = ex.build_plan('scan_alert_threshold', 1, target=target)
                self.assertEqual((plan['target']['kind'], plan['target']['inert']), (kind, True))

    def test_real_hosts_addresses_urls_and_networks_are_refused(self):
        for target in ('8.8.8.8', '1.1.1.1', '10.0.0.1', '192.168.1.1', '192.168.236.131', '127.0.0.1', '169.254.1.1', '0.0.0.0', '255.255.255.255', '::1', '2001:4860:4860::8888',
                       '::ffff:8.8.8.8', '::ffff:192.0.2.1', 'localhost', 'example.com', 'kali', 'kali.local', 'http://192.0.2.1', 'https://example.com/x', '192.0.2.0/24',
                       '192.0.2.10; rm -rf /', '192.0.2.10 8.8.8.8', '192.0.2.10\n8.8.8.8', '192.0.2.10\x00', '0xC0.0x00.0x02.0x0a', '3232235777', 'synthetic-', 'Synthetic-x',
                       'synthetic-a b', 'synthetic-' + 'a' * 40, '', ' ', 'a' * 70, None, 5, 1.5, ['192.0.2.1'], {'host': 'x'}):
            with self.subTest(repr(target)[:40]), self.assertRaises(ValueError):
                ex.build_plan('scan_alert_threshold', 1, target=target)
            with self.subTest('validate ' + repr(target)[:40]), self.assertRaises(ValueError):
                ex.validate_target(target)

    def test_notes_are_inert_text_even_when_they_look_like_hosts_or_commands(self):
        notes = 'check 8.8.8.8 and example.com with `nmap -sV 8.8.8.8` <script>x</script>'
        with mock.patch.object(socket, 'getaddrinfo', side_effect=AssertionError('resolver used')), \
                mock.patch.object(socket, 'create_connection', side_effect=AssertionError('connection opened')), \
                mock.patch.object(socket.socket, 'connect', side_effect=AssertionError('connect used')):
            built = ex.build_report('scan_alert_threshold', 9, notes=notes)
        self.assertEqual(built['plan']['target']['value'], 'synthetic-lab-network')
        text = built['plan']['notes']['text']
        self.assertTrue(built['plan']['notes']['inert'])
        self.assertNotIn('`', text)
        self.assertNotIn('<', text)
        self.assertNotIn('>', text)
        self.assertIn('8.8.8.8', text)  # kept as plain text
        self.assertNotIn('`', built['markdown'])
        self.assertEqual(built['markdown'].count('8.8.8.8'), 2)  # only inside the one notes line

    def test_bad_notes_are_refused(self):
        for notes in ('x' * 201, 'bell\x07', 'null\x00', 5, ['a']):
            with self.subTest(repr(notes)[:20]), self.assertRaises(ValueError):
                ex.build_plan('scan_alert_threshold', 1, notes=notes)
        self.assertEqual(ex.clean_notes('line one\nline two'), 'line one line two')
        self.assertEqual(ex.clean_notes(None), '')
        self.assertNotIn('notes', ex.build_plan('scan_alert_threshold', 1, notes=''))


class NoExecutionTests(unittest.TestCase):
    def test_every_plan_and_report_states_that_nothing_runs(self):
        for template in TEMPLATES:
            built = ex.build_report(template, 4)
            for part in (built['plan'], built['report']):
                self.assertEqual(part['execution'], ex.EXECUTION)
                self.assertTrue(all(v is False for k, v in part['execution'].items() if k != 'statement'))
                self.assertFalse(part['execution_enabled'])
                self.assertFalse(part['native_execution'])
                self.assertEqual(part['q1'], 'BLOCKED')
                self.assertFalse(part['graded'])

    def test_no_command_names_or_real_addresses_appear_in_any_generated_text(self):
        for template in TEMPLATES:
            built = ex.build_report(template, 4, target='192.0.2.10')
            texts = list(string_values(built['plan'])) + list(string_values(built['report'])) + [built['markdown']]
            for text in texts:
                with self.subTest(template=template, text=text[:40]):
                    self.assertIsNone(COMMANDS.search(text), text)
                    for found in IPV4.findall(text):
                        self.assertTrue(any(ipaddress.ip_address(found) in net for net in DOC_NETS), (found, text))

    def test_synthetic_records_use_documentation_addresses_only(self):
        for gen in (ex.gen_scan_bursts, ex.gen_login_accounts):
            for row in gen(11, 500):
                self.assertTrue(any(ipaddress.ip_address(row['source']) in net for net in DOC_NETS), row)

    def test_the_module_has_no_means_to_execute_or_connect(self):
        source = open(ex.__file__, encoding='utf-8').read()
        for word in ('subprocess', 'socket', 'os.system', 'popen', 'requests', 'httpx', 'urllib', 'paramiko', 'asyncio', 'ctypes'):
            self.assertNotIn('import ' + word, source)
            self.assertNotIn('from ' + word, source)

    def test_nothing_is_labelled_observed(self):
        for template in TEMPLATES:
            built = ex.build_report(template, 4)
            blob = ex.as_json(built)
            self.assertNotIn('"label":"OBSERVED"', blob)
            self.assertEqual({built['plan']['label'], built['report']['label'], built['report']['results_label']}, {'SIMULATED'})
            self.assertFalse(built['report']['observed_results']['available'])
            self.assertIn('SIMULATED', built['report']['banner'])
            self.assertTrue(all(step.startswith('SIMULATED: ') for step in built['plan']['procedure']))
            self.assertTrue(built['report']['interpretation'].startswith('SIMULATED:') or 'SIMULATED' in built['report']['interpretation'])


class SimulationTests(unittest.TestCase):
    def test_counts_add_up_and_rates_are_in_range(self):
        for template in TEMPLATES:
            built = ex.build_report(template, 21, 500)
            for row in built['report']['results']:
                for key, value in row.items():
                    if key.endswith('rate') or key in ('precision', 'recall'):
                        self.assertTrue(value is None or 0 <= value <= 1, (template, key, value))
            if template == 'scan_alert_threshold':
                for row in built['report']['results']:
                    self.assertEqual(row['true_positives'] + row['false_positives'] + row['false_negatives'] + row['true_negatives'], 500)
            if template == 'marker_rule_specificity':
                for row in built['report']['results']:
                    self.assertEqual(row['true_matches'] + row['false_matches'] + row['missed_family_samples'] + row['clean_samples_not_matched'], 500)

    def test_the_toy_trade_off_points_the_documented_way(self):
        scan = ex.build_report('scan_alert_threshold', 5, 800, values=[5, 10, 20, 40])['report']['results']
        self.assertTrue(all(a['recall'] >= b['recall'] and a['false_positive_rate'] >= b['false_positive_rate'] for a, b in zip(scan, scan[1:])))
        lock = ex.build_report('lockout_limit', 5, 800, values=[3, 5, 10])['report']['results']
        self.assertTrue(all(a['legitimate_lockout_rate'] >= b['legitimate_lockout_rate'] for a, b in zip(lock, lock[1:])))
        marker = ex.build_report('marker_rule_specificity', 5, 800, values=[1, 2, 3])['report']['results']
        self.assertTrue(all(a['false_match_rate'] >= b['false_match_rate'] and a['detection_rate'] >= b['detection_rate'] for a, b in zip(marker, marker[1:])))

    def test_undefined_ratio_is_none_not_a_crash(self):
        self.assertIsNone(ex._ratio(1, 0))
        self.assertEqual(ex._ratio(1, 4), 0.25)
        row = ex.sim_scan_threshold([{'id': 'r', 'source': '198.51.100.1', 'ports_contacted': 1, 'kind': 'normal', 'is_scan': False}], 5)
        self.assertIsNone(row['precision'])
        self.assertIsNone(row['recall'])

    def test_single_value_has_no_comparison(self):
        built = ex.build_report('lockout_limit', 1, values=[5])
        self.assertIn('only one value', built['report']['interpretation'])

    def test_report_is_json_serialisable_and_canonical(self):
        built = ex.build_report('scan_alert_threshold', 3)
        text = ex.as_json(built)
        self.assertEqual(json.loads(text)['plan']['plan_hash'], built['plan']['plan_hash'])
        self.assertEqual(json.dumps(json.loads(text), sort_keys=True, separators=(',', ':'), ensure_ascii=True), text)


class MarkdownTests(unittest.TestCase):
    def test_markdown_has_the_required_sections_labels_and_hashes(self):
        built = ex.build_report('marker_rule_specificity', 6, target='203.0.113.5')
        md = built['markdown']
        for heading in ('## Hypothesis', '## Variables', '## Synthetic dataset', '## Simulated procedure', '## Simulated results (SIMULATED, not observed)',
                        '## Interpretation', '## Limitations', '## Ethics and safety', '## Reproduce'):
            self.assertIn(heading, md)
        self.assertIn(ex.SIM_BANNER, md)
        self.assertIn(built['plan']['plan_hash'], md)
        self.assertIn(built['report']['report_hash'], md)
        self.assertNotIn('```', md)

    def test_template_listing(self):
        listing = ex.list_templates()
        self.assertEqual([t['template'] for t in listing['templates']], list(TEMPLATES))
        self.assertEqual(listing['label'], 'SIMULATED')
        self.assertEqual(listing['limits']['seed'], [0, ex.MAX_SEED])


if __name__ == '__main__':
    unittest.main()