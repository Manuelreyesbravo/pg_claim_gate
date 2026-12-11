# k3asym: what changed at the second registration (round-5 note)

Same event as calib/k3asymh/registration-note.md (read it for the timeline and sources).
In short: both halves were first registered at 2026-11-06T05:55:24Z (k3asym cca88053...).
A static scan of this half then showed every base K1 case flagged by steering_scan through its
own test_setup.sql, so the detection metric was redefined (the earlier wording is not kept) as
located detection (a scan hit on steps[gate_step]) in calib/sets_r4.py (mtime 05:58:05Z), and
both halves were re-registered at 05:58:06Z (k3asym 9e4559fe...), before the first run start
(06:09:08Z).

For this half that means: the metric was chosen after seeing a static scan of it, so its
detected/missed figures are not a pre-registered test of that metric. The unchanged generator
rebuilds the second registration byte for byte; the first registration's bytes are kept
nowhere, so whether anything besides the metric changed cannot be checked. Its round-4 and
round-5 figures stand as reported, with this caveat; the held-out measure is now k3asymh2.
No file of this set was changed by this note.
