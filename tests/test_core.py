"""Unit tests: python -m pytest -q"""
import os
import tempfile

import numpy as np
import pytest

from trustfed import metrics as M
from trustfed.behavior import Autoencoder, Flow, behaviour_trust, featurize
from trustfed.committee import PostureReport, RoundInputs, run_round
from trustfed.config import Params
from trustfed.crypto import Identity, ReplayGuard
from trustfed.fl import aggregate, model_hash, trust_weighted_trimmed_mean
from trustfed.protocol import Message, MsgType, decode, encode
from trustfed.trust import asymmetric_update, elect_leaders, majority


# ---------------------------------------------------------------- metrics
def test_posture_score_matches_thesis_formula():
    # one metric of priority 4 with R=0.5 among 22 metrics: 100/22 * (4*0.5/5)
    assert M.posture_score({"no_antivirus": 0.5}) == pytest.approx(100 / 22 * 0.4)


def test_hidden_ports_raise_score():
    s, hidden = M.verified_score(1.0, [22], [22, 3389, 80], delta=2.0)
    assert hidden == {3389, 80}
    assert s > 1.0 + 2 * 100 / 22 * 2.0


def test_majority_ports():
    assert M.majority_open_ports({"a": [22, 80], "b": [22], "c": [22, 443]}) == {22}


def test_fail_closed_on_critical():
    assert M.fails_closed({"firewall_off": 0.5})
    assert not M.fails_closed({"no_antivirus": 0.5})
    assert M.fails_closed({}, kev_hit=True)


# ---------------------------------------------------------------- behaviour
def test_behaviour_trust_uses_median_and_ignores_self():
    reports = {"a": {"x": 0.0}, "b": {"x": 0.0}, "c": {"x": 1.0}, "x": {"x": 0.0}}
    assert behaviour_trust("x", reports, {"a", "b", "c", "x"}, m=3, a_crit=0.25) == 1.0
    assert behaviour_trust("x", reports, {"a", "b"}, m=3) is None


def test_autoencoder_learns_and_flags_scans():
    rng = np.random.default_rng(0)
    from trustfed import synthetic as S
    X = featurize([S.benign_flow("x", "web", rng) for _ in range(500)])
    m = Autoencoder(seed=0)
    before = m.errors(X).mean()
    m.train(X, epochs=20)
    assert m.errors(X).mean() < before
    scans = featurize([S.scan_flow("x", rng) for _ in range(100)])
    assert np.median(m.errors(scans)) > np.percentile(m.errors(X), 99)


def test_param_roundtrip():
    m = Autoencoder(seed=1)
    v = m.get()
    assert np.allclose(Autoencoder(seed=2).set(v).get(), v)


# ---------------------------------------------------------------- FL
def test_trimmed_mean_drops_extremes():
    ups = {str(i): np.array([float(i)], dtype=np.float32) for i in range(10)}
    ups["9"] = np.array([1000.0], dtype=np.float32)
    out = trust_weighted_trimmed_mean(ups, {h: 1.0 for h in ups}, beta=0.2)
    assert out[0] < 10


def test_screening_rejects_flipped_and_scaled_updates():
    rng = np.random.default_rng(0)
    base = rng.normal(0, 1, 50)
    ups = {f"h{i}": (base + rng.normal(0, 0.3, 50)).astype(np.float32) for i in range(8)}
    ups["evil"] = (-8 * base).astype(np.float32)
    res = aggregate(ups, {h: 1.0 for h in ups}, beta=0.2, kappa=-0.5, rho=3.0)
    assert res.rejected == ["evil"]
    assert np.dot(res.update, base) > 0


# ---------------------------------------------------------------- trust
def test_asymmetric_update():
    assert asymmetric_update(0.9, 0.2, 0.7) == 0.2
    assert asymmetric_update(0.2, 0.9, 0.7) == pytest.approx(0.41)


def test_leaders_highest_trust_then_address():
    t = {"10.0.0.2": 0.9, "10.0.0.10": 0.9, "10.0.0.3": 0.95, "10.0.0.4": 0.1}
    assert elect_leaders(t, 3) == ["10.0.0.3", "10.0.0.2", "10.0.0.10"]


def test_majority_finds_faulty_leader():
    win, faulty = majority({"a": "x", "b": "x", "c": "y"}, quorum=2)
    assert win == "x" and faulty == ["c"]
    assert majority({"a": "x", "b": "y", "c": "z"}, quorum=2) == (None, [])


# ---------------------------------------------------------------- committee
def _inputs(theta, liar=False):
    hosts = [f"10.0.0.{i}" for i in range(1, 7)]
    post = {h: PostureReport(2.0, [22]) for h in hosts}
    if liar:
        post["10.0.0.6"] = PostureReport(0.0, [])
    probes = {l: {h: [22] for h in hosts} for l in hosts[:3]}
    probes = {l: {**p, "10.0.0.6": [22, 3389, 80, 8080]} for l, p in probes.items()}
    obs = {h: {p: 0.0 for p in hosts if p != h} for h in hosts}
    ups = {h: np.full_like(theta, 0.01) for h in hosts}
    return RoundInputs(1, hosts, {h: 0.8 for h in hosts}, post, probes, obs, ups, theta)


def test_run_round_is_deterministic():
    theta = Autoencoder().get()
    a, b = run_round(_inputs(theta), Params()), run_round(_inputs(theta), Params())
    assert a.digest == b.digest


def test_liar_is_caught_by_probing():
    res = run_round(_inputs(Autoencoder().get(), liar=True), Params())
    assert "10.0.0.6" in res.untrusted
    assert res.hidden_ports["10.0.0.6"] == [22, 80, 3389, 8080]


# ---------------------------------------------------------------- crypto / protocol
def test_message_roundtrip_and_tamper_detection():
    a, b = Identity(), Identity()
    k_ab = a.pairwise_key(b.dh_pub, "A", "B")
    assert k_ab == b.pairwise_key(a.dh_pub, "B", "A")
    msg = Message(MsgType.OBS, "A", "B", 3, 1, {"obs": {"C": 0.5}})
    data = encode(msg, a, k_ab)
    g = ReplayGuard()
    out = decode(data, a.sign_pub, k_ab, g)
    assert out is not None and out.body == {"obs": {"C": 0.5}}
    assert decode(data, a.sign_pub, k_ab, g) is None                       # replay
    assert decode(data.replace(b'"round": 3', b'"round": 4'), a.sign_pub, k_ab) is None   # tampered header
    assert decode(data, b.sign_pub, k_ab) is None                          # wrong signer


def test_identity_persistence():
    i = Identity()
    j = Identity.from_dict(i.to_dict())
    assert i.sign_pub == j.sign_pub and i.dh_pub == j.dh_pub


# ---------------------------------------------------------------- datasets
def test_cicids_parser_on_tiny_sample():
    from trustfed.datasets import cicids_rows
    hdr = (" Source IP, Destination IP, Destination Port, Timestamp, Flow Duration, Total Fwd Packets,"
           " Total Backward Packets,Total Length of Fwd Packets, Total Length of Bwd Packets, SYN Flag Count, Label\n")
    rows = ["192.168.10.5,192.168.10.50,22,3/7/2017 8:55,1000,3,2,100,200,1,BENIGN\n",
            "192.168.10.5,192.168.10.50,80,3/7/2017 8:55,500,1,0,40,0,1,PortScan\n"]
    with tempfile.NamedTemporaryFile("w", suffix=".csv", delete=False) as fh:
        fh.write(hdr + "".join(rows))
    out = cicids_rows(fh.name)
    os.unlink(fh.name)
    assert len(out) == 2 and out[0]["pkts"] == 5 and out[0]["distinct_ports"] == 2
    assert out[0]["duration_ms"] == 1.0


# ---------------------------------------------------------------- flower
def test_flower_strategy_aggregates():
    flwr = pytest.importorskip("flwr")
    from flwr.common import Code, FitRes, Status, ndarrays_to_parameters
    from trustfed.flower_strategy import TrustFedStrategy
    g = [np.zeros((2, 2), dtype=np.float32), np.zeros(2, dtype=np.float32)]
    hosts = [f"h{i}" for i in range(6)]
    strat = TrustFedStrategy(trust_provider=lambda: {h: 0.9 for h in hosts})
    strat._global = g
    res = []
    for h in hosts:
        val = -50.0 if h == "h5" else 1.0
        p = ndarrays_to_parameters([a + val for a in g])
        res.append((None, FitRes(Status(Code.OK, ""), p, 10, {"host_id": h})))
    params, info = strat.aggregate_fit(1, res, [])
    assert info["rejected"] == 1
    from flwr.common import parameters_to_ndarrays
    assert np.allclose(parameters_to_ndarrays(params)[0], 1.0)


def test_nft_ruleset():
    from trustfed.enforce import nft_ruleset
    r = nft_ruleset(["10.0.0.7", "10.0.0.3"], 9500)
    assert "udp dport 9500 accept" in r and "ip saddr { 10.0.0.3, 10.0.0.7 } drop" in r
    assert "drop" not in nft_ruleset([], 9500)


def test_windows_firewall_script_keeps_agent_port_open():
    from trustfed.enforce import windows_script
    ps = windows_script(["10.0.0.7"], 9500)
    assert "-LocalPort '1-9499','9501-65535'" in ps and "'10.0.0.7'" in ps
    assert "New-NetFirewallRule" not in windows_script([], 9500)


def test_compose_file_has_one_service_per_host():
    from sim.docker_lan import compose_yaml
    y = compose_yaml(3, "10.0.0.0/24", 5, "/c", "/r", "img")
    assert y.count("ipv4_address") == 3 and "gateway: 10.0.0.254" in y and "NET_ADMIN" in y


# ---------------------------------------------------------------- exposure tracing (TraceFed)
def test_exposure_counts_anomalous_contacts_not_ordinary_traffic():
    from trustfed.exposure import exposure_scores
    hosts = ["a", "b", "c", "k"]
    window = [{"a": {"k": [15, 6.0]}, "b": {"k": [15, 0.0]}}]       # a got attack flows from k, b only normal ones
    e = exposure_scores(hosts, window, {"k"}, set(), {}, n0=3.0, second_order=0.3, quarantine_rounds=4, eps=0.02)
    assert e["k"] == 1.0 and e["a"] > 0.8 and e["b"] < 0.2 and e["c"] == 0.0


def test_exposure_decays_over_incubation():
    from trustfed.exposure import exposure_scores
    e = exposure_scores(["a"], [{}], set(), set(), {"a": 0.9}, 3.0, 0.3, quarantine_rounds=4)
    assert e["a"] == pytest.approx(0.675)


def test_rollback_point_finds_oldest_round_with_new_symptomatic_trainer():
    from trustfed.exposure import rollback_point
    cps = [{"round": 1, "trainers": ["a"]}, {"round": 2, "trainers": ["k"]}, {"round": 3, "trainers": ["k"]}]
    assert rollback_point(cps, {"k"}) == 1
    assert rollback_point(cps, {"z"}) is None


def test_round_quarantines_exposed_host_and_stays_deterministic():
    from trustfed.committee import new_memory
    theta = Autoencoder().get()
    hosts = [f"10.0.0.{i}" for i in range(1, 8)]
    post = {h: PostureReport(1.0, []) for h in hosts}
    obs = {h: {p: (1.0 if p == "10.0.0.7" else 0.0) for p in hosts if p != h} for h in hosts}  # .7 is symptomatic
    contacts = {"10.0.0.2": {"10.0.0.7": [15, 9.0]}}                                         # .2 accepted its attacks
    inp = RoundInputs(1, hosts, {h: 0.9 for h in hosts}, post, {}, obs, {}, theta, set(), {}, contacts, new_memory())
    r1, r2 = run_round(inp, Params()), run_round(inp, Params())
    assert r1.digest == r2.digest
    assert "10.0.0.7" in r1.untrusted and r1.quarantined == ["10.0.0.2"]
    assert "10.0.0.2" not in r1.leaders


def test_trust_krum_uses_only_eligible_hosts_and_is_deterministic():
    theta = Autoencoder().get()
    P = Params(aggregator="trust-krum")
    a, b = run_round(_inputs(theta), P), run_round(_inputs(theta), P)
    assert a.digest == b.digest
    assert not a.rejected                      # no screening, so no strikes from rejection


def test_exposure_variants():
    from trustfed.exposure import exposure_scores, exposure_scores_variant
    hosts = ["a", "b"]
    window = [{"b": {"a": [10, 5]}}, {"b": {"a": [10, 5]}}]
    # retrospective: a is symptomatic now -> both rounds of a->b count
    ret = exposure_scores(hosts, window, {"a"}, set(), {}, 3.0, 0.3, 4, 0.02, 0.0)
    # concurrent: a was not a source in the first round -> only today's contact counts
    con = exposure_scores_variant("concurrent", hosts, window, [{}, {"a": 1.0}], {"a": 1.0}, {}, {}, {"a"},
                                  3.0, 4, 0.02, 0.0)
    assert ret["b"] > con["b"] > 0
    # cumulative: a newly a source -> whole window counts once; next round only the new contact counts
    c1 = exposure_scores_variant("cumulative", hosts, window, [], {"a": 1.0}, {}, {}, {"a"}, 3.0, 4, 0.02, 0.0)
    assert abs(c1["b"] - ret["b"]) < 1e-6
    c2 = exposure_scores_variant("cumulative", hosts, window, [], {"a": 1.0}, {"a": 1.0}, c1, {"a"}, 3.0, 4, 0.02, 0.0)
    assert 0.75 * c1["b"] < c2["b"] <= 1.0      # new contact adds to the decayed exposure



def test_leaders_exclude_quarantined_and_untrusted():
    from trustfed.trust import elect_leaders
    trust = {"10.0.0.%d" % i: 0.9 - 0.01 * i for i in range(1, 8)}
    quarantined, untrusted, penalized = {"10.0.0.1"}, {"10.0.0.2"}, {"10.0.0.3"}
    leaders = elect_leaders(trust, 3, exclude=penalized | quarantined | untrusted)
    assert leaders == ["10.0.0.4", "10.0.0.5", "10.0.0.6"]


def test_run_round_leader_fallback_never_uses_symptomatic_or_quarantined_first():
    """Integration test of the leader fallback inside run_round (degraded committee)."""
    from trustfed.committee import new_memory
    theta = Autoencoder().get()
    hosts = [f"10.0.0.{i}" for i in range(1, 8)]
    post = {h: PostureReport(1.0, []) for h in hosts}
    obs = {h: {p: (1.0 if p == "10.0.0.7" else 0.0) for p in hosts if p != h} for h in hosts}  # .7 symptomatic
    contacts = {"10.0.0.2": {"10.0.0.7": [15, 9.0]}}                                         # .2 exposed
    prev = {h: 0.1 for h in hosts}                    # every host far below tau: nobody trusted after the round
    inp = RoundInputs(1, hosts, prev, post, {}, obs, {}, theta, {"10.0.0.1"}, {}, contacts, new_memory())
    r = run_round(inp, Params())
    assert len(r.leaders) == 3 and r.committee_degraded
    assert "10.0.0.7" not in r.leaders and "10.0.0.1" not in r.leaders      # symptomatic / penalised
    if "10.0.0.2" in r.quarantined:
        assert "10.0.0.2" not in r.leaders                                  # enough non-quarantined hosts
    # normal operation: trusted hosts available -> not degraded, quarantined host never leads
    inp2 = RoundInputs(1, hosts, {h: 0.9 for h in hosts}, post, {}, obs, {}, theta, set(), {}, contacts, new_memory())
    r2 = run_round(inp2, Params())
    assert not r2.committee_degraded and "10.0.0.2" not in r2.leaders and "10.0.0.7" not in r2.leaders


def test_live_traffic_flows_and_contacts():
    """Live lab: dropped connections are observed (flows) but are not contacts."""
    from types import SimpleNamespace
    from trustfed.live import LiveTraffic
    agent = SimpleNamespace(id="10.0.0.1", R=4.0, history=[])
    lt = LiveTraffic(agent, {"ports": {"10.0.0.1": 1, "10.0.0.2": 2, "10.0.0.3": 3}, "t0": 0.0})
    lt.records = [(10.0, "10.0.0.2", 80, 5, 500, 100.0, False), (10.5, "10.0.0.2", 22, 1, 60, 1.0, False),
                  (11.0, "10.0.0.3", 7, 1, 60, 1.0, True)]
    flows = lt.window(9.0, 12.0)
    assert len(flows) == 3 and {f.distinct_ports for f in flows if f.src == "10.0.0.2"} == {2}
    assert lt.accepted_counts(9.0, 12.0) == {"10.0.0.2": 2}


def test_scores_stay_in_unit_interval_on_random_inputs():
    """E (all exposure models) and the trust T of every host stay in [0, 1] on random reports."""
    from trustfed.committee import new_memory
    from trustfed.exposure import exposure_scores, exposure_scores_variant
    rng = np.random.default_rng(7)
    hosts = [f"10.0.0.{i}" for i in range(1, 9)]
    theta = Autoencoder().get()
    for _ in range(30):
        window = [{h: {p: [int(rng.integers(0, 40)), float(rng.uniform(0, 40))] for p in hosts if p != h
                       and rng.random() < 0.5} for h in hosts} for _ in range(int(rng.integers(1, 4)))]
        src = {h for h in hosts if rng.random() < 0.3}
        prev = {h: float(rng.uniform(0, 1)) for h in hosts}
        for e in (exposure_scores(hosts, window, src, set(), prev, 3.0, 0.3, 4, 0.02, float(rng.uniform(0, .5))),
                  exposure_scores_variant("concurrent", hosts, window, [{s: 1.0 for s in src}] * len(window),
                                          {s: 1.0 for s in src}, {}, prev, src, 3.0, 4, 0.02, 0.1),
                  exposure_scores_variant("cumulative", hosts, window, [], {s: 1.0 for s in src}, {}, prev, src,
                                          3.0, 4, 0.02, 0.1)):
            assert all(0.0 <= v <= 1.0 for v in e.values())
        post = {h: PostureReport(float(rng.uniform(0, 30)), []) for h in hosts}
        obs = {h: {p: float(rng.uniform(0, 1)) for p in hosts if p != h} for h in hosts}
        inp = RoundInputs(1, hosts, prev, post, {}, obs, {}, theta, set(), {}, window[0], new_memory())
        r = run_round(inp, Params())
        assert all(0.0 <= t <= 1.0 for t in r.trust.values())
