"""Deterministic positive and negative controls for native decision replay."""
import base64
import unittest

from verify import Replay, ZERO, cut_digest, u64


class DecisionTests(unittest.TestCase):
    def setUp(self):
        self.keys = [bytes([i]) * 32 for i in range(1, 5)]
        self.names = [base64.b64encode(k).decode() for k in self.keys]
        self.header = bytes([17]) * 32

    def replay(self, variant):
        replay = Replay(variant, {"members":[k.hex() for k in self.keys]})
        replay.event({"event":"committee","f":1,"threshold":3,"stakes":dict.fromkeys(self.names,1)})
        return replay

    def votes(self, replay, r, identifier, voters=(0,1,2)):
        for i,voter in enumerate(voters):
            replay.event({"event":"decide","crossed":i==2,"message":{
                "author":self.names[voter],"origin":self.names[r % 4],"round":r,"id":list(identifier)}})

    def cut(self):
        return {"round":1,"proposer":self.names[1],"parent_cut":list(ZERO),
                "tips":{self.names[0]:{"header_digest":list(self.header),"height":1}}}

    def mempool_decision(self):
        r = self.replay("simpleit-mempool")
        cut = self.cut()
        anchor = cut_digest(cut)
        self.votes(r,1,anchor)
        r.event({"event":"apply","round":1,"anchor":list(anchor),"cuts":[cut]})
        return r

    def expansion(self):
        return {"event":"expand","round":1,"headers":[{"author":self.names[0],"height":1,
                  "id":list(self.header),"parent":list(ZERO)}]}

    def test_full_mempool_cut_binds_canonical_output_and_round(self):
        replay = self.mempool_decision()
        replay.event(self.expansion())
        bincode = u64(44) + self.names[0].encode() + u64(1) + u64(0) + ZERO + self.header
        replay.materialized({"round":1,"native_header_bincode_hex":bincode.hex()})
        self.assertEqual(len(replay.expected),0)
        with self.assertRaisesRegex(ValueError,"diverges"):
            replay.materialized({"round":1,"native_header_bincode_hex":bincode.hex()})

    def test_duplicated_missing_or_premature_quorums_fail(self):
        for variant in ("simpleit-mempool","simpleit-dispersed"):
            replay = self.replay(variant)
            with self.assertRaisesRegex(ValueError,"repeated DECIDE"):
                self.votes(replay,1,self.header,(0,0))
            replay = self.replay(variant)
            with self.assertRaisesRegex(ValueError,"incorrect native DECIDE"):
                replay.event({"event":"decide","crossed":True,"message":{
                    "id":list(self.header),"round":1,"author":self.names[0],"origin":self.names[1]}})
            with self.assertRaisesRegex(ValueError,"lacks matching"):
                replay.event({"event":"apply","round":1,"anchor":list(self.header)})

    def test_cut_expansion_incomplete_or_unrelated_to_tip_fails(self):
        replay = self.mempool_decision()
        with self.assertRaisesRegex(ValueError,"incomplete"):
            replay.event({"event":"expand","round":1,"headers":[]})
        replay = self.mempool_decision()
        e = self.expansion()
        e["headers"][0]["id"] = [21]*32
        with self.assertRaisesRegex(ValueError,"tip differs"):
            replay.event(e)

    def test_dispersed_round_two_after_timed_out_first_leader(self):
        def apply(r):
            self.votes(r,2,self.header)
            r.event({"event":"apply","round":2,"anchor":list(self.header),"previous":0,
                     "headers":[{"id":list(self.header),"round":2,"parent":list(ZERO),
                         "certificate":{"round":2,"header_id":list(self.header),"origin":self.names[2]}}]})
        with self.assertRaisesRegex(ValueError,"missing timeout"):
            apply(self.replay("simpleit-dispersed"))
        replay = self.replay("simpleit-dispersed")
        replay.event({"event":"timeout","certificate":{"round":1,"timeouts":self.names[:3]}})
        apply(replay)
        self.assertEqual(replay.expected[0],(2,self.keys[2],2,self.header,ZERO))

    def test_cut_certificate_voter_tally_and_observed_round(self):
        replay = self.replay("simpleit-mempool")
        event = {"event":"cut_certificate","certificate":{"round":3,"cut_id":list(self.header),"votes":self.names[:3]}}
        replay.event(event)
        self.assertIn((3,self.header),replay.cut_certificates)
        event["certificate"]["votes"] = [self.names[0],self.names[1],self.names[0]]
        with self.assertRaisesRegex(ValueError,"invalid native certificate"):
            replay.event(event)


if __name__ == "__main__":
    unittest.main()
