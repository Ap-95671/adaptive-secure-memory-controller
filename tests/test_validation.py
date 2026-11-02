"""Regression tests for fixed-size records and mutation-free input rejection."""
from copy import deepcopy
from dataclasses import fields
import unittest

from secure_ram.controller import Controller, Costs, risk_score, risk_level


class ValidationTests(unittest.TestCase):
    def snapshot(self, c):
        return deepcopy((c.pages, c.ram, c.metrics, c.events, c.clock,
                         c._next_pid, c._rng.getstate()))

    def rejected(self, c, operation):
        before = self.snapshot(c)
        with self.assertRaises(ValueError):
            operation()
        self.assertEqual(self.snapshot(c), before)

    def test_configuration_rejects_non_integer_and_invalid_ranges(self):
        for field in ("page_size", "capacity", "rotation_interval", "cooldown", "seed"):
            for value in (1.0, 1.5, True, False, None, "2", [], float("nan"), float("inf"), -1):
                with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                    Controller(**{field: value})
        for kwargs in ({"page_size": 0}, {"capacity": 1}, {"rotation_interval": 0}):
            with self.subTest(kwargs=kwargs), self.assertRaises(ValueError):
                Controller(**kwargs)

    def test_costs_reject_invalid_types_before_controller_creation(self):
        for field in fields(Costs):
            for value in (1.5, True, None, "3", -1, float("nan"), float("inf")):
                with self.subTest(field=field.name, value=value), self.assertRaises(ValueError):
                    Costs(**{field.name: value})
        for value in ({}, False, 0, "costs"):
            with self.subTest(value=value), self.assertRaises(ValueError):
                Controller(costs=value)

    def test_risk_inputs_reject_coercion_and_out_of_range_values(self):
        for value in (1.0, 1.5, True, None, "1", [], float("nan"), -1):
            for operation in (lambda: risk_score(value), lambda: risk_score(1, probes=value),
                              lambda: risk_level(value)):
                with self.subTest(value=value), self.assertRaises(ValueError):
                    operation()
        for operation in (lambda: risk_score(4), lambda: risk_level(101),
                          lambda: risk_score(1, context=1.0), lambda: risk_score(1, context=2)):
            with self.assertRaises(ValueError):
                operation()

    def test_allocation_rejects_invalid_input_without_consuming_state(self):
        for mode in ("normal", "full", "adaptive"):
            c = Controller(mode=mode, page_size=128)
            cases = [{"sensitivity": v} for v in (1.0, True, "1", None, 4)]
            cases += [{"owner": v} for v in (1.0, True, -1, 2**64)]
            cases += [{"lifetime": v} for v in (1.5, True, 0, "3")]
            cases += [{"data": v} for v in (5, "text", None, [1, 2], b"x"*129)]
            for kwargs in cases:
                with self.subTest(mode=mode, kwargs=kwargs):
                    self.rejected(c, lambda: c.allocate(**kwargs))

    def test_request_rejection_does_not_advance_time_or_expire_pages(self):
        c = Controller(page_size=128)
        p = c.allocate(sensitivity=2, lifetime=1)
        for value in (1.0, True, "1", None, [], -1):
            operations = [lambda: c.read(p, actor=value), lambda: c.write(p, b"x", actor=value),
                          lambda: c.read(value), lambda: c.write(value, b"x"),
                          lambda: c.read(p, offset=value), lambda: c.write(p, b"x", offset=value)]
            if value is not None:  # None means "remainder of page" for read length.
                operations.append(lambda: c.read(p, length=value))
            for operation in operations:
                with self.subTest(value=value):
                    self.rejected(c, operation)
        for value in (8, "text", None, [1, 2]):
            self.rejected(c, lambda: c.write(p, value))

    def test_supervisor_and_attack_hook_input_validation(self):
        c = Controller(page_size=128)
        p = c.allocate()
        for value in (1.0, True, None, "1", -1, []):
            for operation in (lambda: c.advance(value), lambda: c.release(value),
                              lambda: c.settle(value), lambda: c.tamper(p, byte=value),
                              lambda: c.replay(value, b"x"*128),
                              lambda: c.set_context(value, False)):
                with self.subTest(value=value):
                    self.rejected(c, operation)
        for value in (1.0, 2, None, "1", []):
            self.rejected(c, lambda: c.set_context(p, value))

    def test_replay_rejects_short_and_long_records_at_every_level(self):
        for level in range(4):
            c = Controller(page_size=128)
            p = c.allocate(sensitivity=level, data=b"unchanged")
            raw = c.raw_dump()[c.pages[p].slot]
            for value in (b"", raw[:4], raw[:-1], raw+b"x"):
                with self.subTest(level=level, size=len(value)):
                    self.rejected(c, lambda: c.replay(p, value))
            self.assertEqual(c.read(p), b"unchanged".ljust(128, b"\0"))

    def test_replay_does_not_convert_integer_to_zero_filled_record(self):
        for level in range(4):
            c = Controller(page_size=128)
            p = c.allocate(sensitivity=level)
            for value in (128, 144, "x"*128, [0]*128, None):
                with self.subTest(level=level, value_type=type(value)):
                    self.rejected(c, lambda: c.replay(p, value))

    def test_full_length_replay_still_succeeds_without_authentication(self):
        for level in (0, 1):
            c = Controller(page_size=128)
            p = c.allocate(sensitivity=level, data=b"old")
            raw = c.raw_dump()[c.pages[p].slot]
            # Reads do not change the version. Bit-tampered records are still
            # accepted at L0/L1: record-size validation is not integrity security.
            changed = bytes([raw[0] ^ 1]) + raw[1:]
            c.replay(p, changed)
            plain = c.read(p)
            self.assertEqual(len(plain), 128)
            self.assertNotEqual(plain[:3], b"old")
            c.replay(p, raw)
            self.assertEqual(c.read(p, length=3), b"old")

    def test_bytearray_and_memoryview_payloads_are_copied(self):
        for wrapper in (bytearray, memoryview):
            c = Controller(page_size=128)
            source = bytearray(b"original")
            p = c.allocate(data=wrapper(source), sensitivity=2)
            source[0] = 0
            self.assertEqual(c.read(p, length=8), b"original")
            c.write(p, wrapper(b"new"))
            raw = bytearray(c.raw_dump()[c.pages[p].slot])
            c.replay(p, wrapper(raw))
            raw[0] ^= 1
            self.assertEqual(c.read(p, length=3), b"new")

    def test_direct_malformed_ram_record_never_returns_short_page(self):
        for level in range(4):
            c = Controller(page_size=128)
            p = c.allocate(sensitivity=level)
            # Direct mutation bypasses supported hooks; internal shape guard
            # catches the broken model invariant even at unauthenticated levels.
            c.ram[c.pages[p].slot] = b"bad"
            with self.assertRaises(ValueError):
                c.read(p)

    def test_valid_boundaries_and_boolean_context_remain_supported(self):
        c = Controller(page_size=1, capacity=2, rotation_interval=1, cooldown=0, seed=0)
        p = c.allocate(owner=2**64-1, sensitivity=3, data=b"x", lifetime=10)
        self.assertEqual(c.read(p, actor=2**64-1), b"x")
        self.assertEqual(c.read(p, actor=2**64-1, offset=1, length=0), b"")
        c.set_context(p, True)
        c.set_context(p, False)
        c.advance(0)
        self.assertEqual(risk_score(3, probes=100), 100)
        self.assertEqual(risk_score(1, context=True), risk_score(1, context=1))
        self.assertEqual(Costs(memory=0).memory, 0)


if __name__ == "__main__":
    unittest.main()
