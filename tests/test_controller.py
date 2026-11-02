import unittest
from secure_ram.controller import (Controller, AccessDenied, IntegrityViolation,
                                   PageUnavailable, risk_score, risk_level)


class ControllerTests(unittest.TestCase):
    def make(self, **kw):
        return Controller(page_size=128, **kw)

    def test_roundtrip_all_levels_and_partial_write(self):
        for level in range(4):
            c = self.make()
            p = c.allocate(sensitivity=level, data=b"secret")
            c.write(p, b"XYZ", offset=2)
            self.assertEqual(c.read(p, length=6), b"seXYZt")
            self.assertEqual(c.read(p)[6:], b"\0" * 122)

    def test_baselines_keep_acl(self):
        for mode in ("normal", "full", "adaptive"):
            c = self.make(mode=mode)
            p = c.allocate(data=b"a")
            with self.assertRaises(AccessDenied):
                c.read(p, actor=2)
            with self.assertRaises(AccessDenied):
                c.write(p, b"b", actor=2)
            self.assertEqual(c.read(p, length=1), b"a")

    def test_dump_plaintext_and_ciphertext(self):
        for level in range(4):
            c = self.make()
            p = c.allocate(sensitivity=level, data=b"highly-sensitive-token")
            raw = c.raw_dump()[c.pages[p].slot]
            self.assertEqual(b"highly-sensitive-token" in raw, level == 0)

    def test_tamper_unauthenticated_and_authenticated(self):
        for level in range(4):
            c = self.make()
            p = c.allocate(sensitivity=level, data=b"a")
            c.tamper(p)
            if level < 2:
                self.assertNotEqual(c.read(p, length=1), b"a")
            else:
                with self.assertRaises(IntegrityViolation):
                    c.read(p)
                with self.assertRaises(PageUnavailable):
                    c.read(p)

    def test_replay_with_valid_old_tag_rejected(self):
        for level in (2, 3):
            c = self.make()
            p = c.allocate(sensitivity=level, data=b"old")
            old = c.raw_dump()[c.pages[p].slot]
            c.write(p, b"new")
            c.replay(p, old)
            with self.assertRaises(IntegrityViolation):
                c.read(p)

    def test_cross_page_splice_rejected(self):
        c = self.make()
        a = c.allocate(sensitivity=2)
        b = c.allocate(sensitivity=2)
        c.replay(b, c.raw_dump()[c.pages[a].slot])
        with self.assertRaises(IntegrityViolation):
            c.read(b)

    def test_escalation_never_serves_denied_request(self):
        c = self.make()
        p = c.allocate(sensitivity=1, data=b"secret")
        for _ in range(3):
            with self.assertRaises(AccessDenied):
                c.read(p, actor=99)
        self.assertEqual(c.pages[p].level, 3)
        self.assertEqual(c.read(p, length=6), b"secret")

    def test_context_and_floor_and_cooldown(self):
        c = self.make()
        p = c.allocate(sensitivity=2)
        c.set_context(p, 1)
        self.assertEqual(c.pages[p].level, 3)
        c.set_context(p, 0)
        self.assertFalse(c.settle(p))
        c.advance(8)
        self.assertTrue(c.settle(p))
        self.assertEqual(c.pages[p].level, 2)

    def test_corruption_cannot_be_laundered_by_transition_or_write(self):
        for operation in ("transition", "write"):
            c = self.make()
            p = c.allocate(sensitivity=2)
            c.tamper(p)
            with self.assertRaises(IntegrityViolation):
                c.set_context(p, 1) if operation == "transition" else c.write(p, b"clean")
            self.assertEqual(c.pages[p].state, "QUARANTINED")

    def test_rotation_changes_key_frame_and_scrubs_old_frame(self):
        c = self.make(rotation_interval=2)
        p = c.allocate(sensitivity=3, data=b"key")
        original = c.pages[p]
        slot, key = original.slot, original.key
        c.read(p)
        c.read(p)
        c.read(p)
        self.assertNotEqual(c.pages[p].slot, slot)
        self.assertNotEqual(c.pages[p].key, key)
        self.assertTrue(all(b == 0 for b in c.ram[slot]))
        self.assertIsNone(original.key)
        self.assertEqual(c.read(p, length=3), b"key")

    def test_migration_abort_preserves_committed_page(self):
        c = self.make(capacity=2)
        p = c.allocate(sensitivity=2, data=b"survives")
        original = c.pages[p]
        generation = (original.slot, original.level, original.key,
                      original.key_id, original.epoch, original.version)
        record = c.ram[original.slot]
        staged_slot = next(iter(set(range(c.capacity)) - {original.slot}))
        with self.assertRaises(RuntimeError):
            c._migrate(original, 3, "test", fail_before_commit=True)
        self.assertIs(c.pages[p], original)
        self.assertEqual((original.slot, original.level, original.key,
                          original.key_id, original.epoch, original.version), generation)
        self.assertEqual(c.ram[original.slot], record)
        self.assertEqual(c.ram[staged_slot], b"\0" * (c.page_size + 16))
        self.assertEqual(c.key_registry[original.key_id]["status"], "ACTIVE")
        staged_keys = [r for k, r in c.key_registry.items() if k != original.key_id]
        self.assertEqual(len(staged_keys), 1)
        self.assertEqual(staged_keys[0]["status"], "ABORTED")
        self.assertIsNotNone(staged_keys[0]["retired_tick"])
        self.assertEqual(c._slot(), staged_slot)
        self.assertEqual(c.metrics["remaps"], 0)
        self.assertEqual(c.metrics["aborted_transitions"], 1)
        self.assertEqual(c.read(p, length=8), b"survives")

    def test_capacity_reserves_migration_frame(self):
        c = self.make(capacity=3)
        a = c.allocate(sensitivity=2)
        c.allocate()
        with self.assertRaises(MemoryError):
            c.allocate()
        c.set_context(a, 1)
        self.assertEqual(c.pages[a].level, 3)

    def test_release_expiry_and_no_handle_reuse(self):
        c = self.make()
        p = c.allocate(sensitivity=3, lifetime=2)
        saved = c.pages[p]
        c.read(p)
        with self.assertRaises(PageUnavailable):
            c.read(p)
        self.assertIsNone(saved.key)
        self.assertEqual(saved.state, "RELEASED")
        self.assertNotEqual(c.allocate(), p)
        self.assertTrue(all(x == 0 for x in c.ram[saved.slot]))

    def test_boundary_checks_do_not_mutate_page(self):
        c = self.make()
        p = c.allocate()
        for offset, length in ((-1, 1), (127, 2), (0, -1)):
            with self.assertRaises(ValueError):
                c.read(p, offset=offset, length=length)
        self.assertEqual(c.clock, 0)

    def test_thresholds(self):
        self.assertEqual([risk_level(x) for x in (0,24,25,49,50,79,80,100)], [0,0,1,1,2,2,3,3])
        self.assertEqual([risk_score(i) for i in range(4)], [15,38,67,91])
        self.assertEqual(risk_score(3, 3, 1), 100)

    def test_known_cycle_accounting(self):
        c = self.make(mode="normal")
        p = c.allocate()
        # 128-byte allocation: 2 * 40. Read: 2 metadata + 2 * 40.
        c.read(p)
        self.assertEqual(c.metrics["cycles"], 162)
        c.write(p, b"x")
        self.assertEqual(c.metrics["cycles"], 324)

    def test_same_seed_does_not_reuse_encryption_keys(self):
        a, b = self.make(), self.make()
        p, q = a.allocate(sensitivity=2), b.allocate(sensitivity=2)
        self.assertNotEqual(a.pages[p].key, b.pages[q].key)

    def test_downgrade_then_repromotion_and_nonce_guard(self):
        c = self.make()
        p = c.allocate(sensitivity=1, data=b"data")
        c.set_context(p, 1)
        c.set_context(p, 0)
        c.advance(8)
        c.settle(p)
        self.assertEqual(c.pages[p].level, 1)
        c.set_context(p, 1)
        self.assertEqual(c.read(p, length=4), b"data")
        c = self.make(mode="normal")
        p = c.allocate()
        c.pages[p].version = 2**64 - 1
        with self.assertRaises(OverflowError):
            c.write(p, b"x")


if __name__ == "__main__":
    unittest.main()
