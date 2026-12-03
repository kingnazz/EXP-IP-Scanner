# Soundtrack for the brag video: 120 BPM, A minor, 48 s, synthesized with numpy.
# Music and effects share one beat grid counted from frame 0.
import numpy as np, wave

SR = 48000
DUR = 48.0
BPM = 120
BEAT = 60 / BPM
N = int(SR * DUR)
rng = np.random.default_rng(7)

L = np.zeros(N); R = np.zeros(N)
send = np.zeros(N)  # reverb send (mono)
duck = np.ones(N)

def idx(t): return int(round(t * SR))

def add(sig, t, gain=1.0, pan=0.0, rev=0.0):
    i = idx(t)
    if i >= N: return
    sig = sig[: N - i] * gain
    l = np.cos((pan + 1) * np.pi / 4); r = np.sin((pan + 1) * np.pi / 4)
    L[i:i+len(sig)] += sig * l * 1.414
    R[i:i+len(sig)] += sig * r * 1.414
    send[i:i+len(sig)] += sig * rev

def env(n, a, d_tau, sus_len=None):
    t = np.arange(n) / SR
    e = np.exp(-t / d_tau)
    att = int(a * SR)
    if att > 0:
        e[:att] *= np.linspace(0, 1, att)
    return e

def onepole_lp(x, fc):
    a = np.exp(-2 * np.pi * fc / SR)
    y = np.empty_like(x); acc = 0.0
    # vectorised via lfilter-like recursion is not in numpy; use a chunked loop
    for i in range(len(x)):
        acc = (1 - a) * x[i] + a * acc
        y[i] = acc
    return y

def hp(x, fc):
    return x - onepole_lp(x, fc)

def note(n):  # midi -> Hz
    return 440 * 2 ** ((n - 69) / 12)

# --- Chords: Am F C G, one bar (2 s) each ---------------------------------
PROG = [
    (45, [57, 60, 64, 69]),  # Am
    (41, [53, 57, 60, 65]),  # F
    (48, [55, 60, 64, 67]),  # C
    (43, [55, 59, 62, 67]),  # G
]
BAR = 4 * BEAT
nbars = int(np.ceil(DUR / BAR))

# Kick
def kick():
    n = int(0.45 * SR); t = np.arange(n) / SR
    f = 45 + 95 * np.exp(-t / 0.035)
    ph = 2 * np.pi * np.cumsum(f) / SR
    s = np.sin(ph) * np.exp(-t / 0.16)
    s[:int(0.002*SR)] *= np.linspace(0, 1, int(0.002*SR))
    click = rng.standard_normal(n) * np.exp(-t / 0.003) * 0.15
    return s + click
K = kick()

# Hat
def hat(len_s=0.06):
    n = int(len_s * SR)
    s = rng.standard_normal(n) * np.exp(-np.arange(n) / SR / (len_s / 4))
    return s
H = hp(hat(), 7000)

# Clap
def clap():
    n = int(0.3 * SR); t = np.arange(n) / SR
    nz = rng.standard_normal(n)
    e = np.zeros(n)
    for off in (0, 0.011, 0.022):
        o = int(off * SR)
        e[o:] += np.exp(-(t[: n - o]) / 0.05)
    s = hp(nz, 900) * e * 0.5
    s = onepole_lp(s, 6000)
    return s
C = clap()

# Pluck
def pluck(f, length=0.35, bright=1.0):
    n = int(length * SR); t = np.arange(n) / SR
    s = (np.sin(2*np.pi*f*t) + 0.35*bright*np.sin(2*np.pi*2*f*t)*np.exp(-t/0.05) + 0.15*np.sin(2*np.pi*3*f*t)*np.exp(-t/0.03))
    e = np.exp(-t / 0.11); e[:96] *= np.linspace(0, 1, 96)
    return s * e

# Pad voice
def pad(freqs, length):
    n = int(length * SR); t = np.arange(n) / SR
    s = np.zeros(n)
    for f in freqs:
        for det in (-0.12, 0.12):
            ff = f * 2 ** (det / 12)
            ph = (ff * t) % 1.0
            s += (2 * ph - 1) * 0.5
    s = onepole_lp(s, 1100)
    a = int(0.25 * SR); r = int(0.3 * SR)
    e = np.ones(n); e[:a] = np.linspace(0, 1, a); e[-r:] *= np.linspace(1, 0, r)
    return s * e / len(freqs)

# Bass
def bass(f, length):
    n = int(length * SR); t = np.arange(n) / SR
    s = np.sin(2*np.pi*f*t) + 0.25*np.sin(2*np.pi*2*f*t)
    e = np.exp(-t / 0.22); e[:120] *= np.linspace(0, 1, 120)
    rel = int(0.02 * SR); e[-rel:] *= np.linspace(1, 0, rel)
    return s * e

for b in range(nbars):
    t0 = b * BAR
    root, ch = PROG[b % 4]
    full = t0 >= 6.0 - 1e-6
    # pad
    add(pad([note(x) for x in ch[:3]], BAR + 0.05), t0, gain=0.16 if full else 0.13, pan=0.0, rev=0.25)
    for k in range(8):  # eighth-note bass
        tt = t0 + k * BEAT / 2
        if tt >= DUR: break
        add(bass(note(root + 12 * (k % 2 == 1 and full)), BEAT / 2 - 0.01), tt, gain=0.30 if full else 0.22)
    for k in range(16):  # sixteenth arp
        tt = t0 + k * BEAT / 4
        if tt >= DUR: break
        if not full and k % 2: continue
        pat = [0, 1, 2, 3, 2, 1, 2, 3] if (b // 4) % 2 == 0 else [0, 2, 1, 3, 0, 2, 3, 1]
        n_ = ch[pat[k % 8]] + 12 + (12 if (b // 4) % 3 == 2 and k % 4 == 0 else 0)
        add(pluck(note(n_)), tt, gain=0.075 if (k % 4) else 0.1, pan=(-0.45 if k % 2 else 0.45), rev=0.35)

nb = int(DUR / BEAT)
for i in range(nb):
    tt = i * BEAT
    kg = 0.55 if tt < 6.0 else 0.85
    add(K, tt, gain=kg)
    # sidechain duck after each kick
    j = idx(tt); n = int(0.25 * SR)
    d = 1 - 0.45 * np.exp(-np.arange(n) / SR / 0.07)
    duck[j:j+n] = np.minimum(duck[j:j+n], d[: max(0, min(n, N - j))])
    add(H, tt + BEAT / 2, gain=0.06 if tt < 6.0 else 0.09, pan=0.25)
    if tt >= 6.0 and i % 2 == 1:
        add(C, tt, gain=0.22, rev=0.3)
    if tt >= 6.0:
        add(H, tt + BEAT / 4, gain=0.035, pan=-0.3)
        add(H, tt + 3 * BEAT / 4, gain=0.035, pan=-0.3)

# Apply ducking to the music bus so far (everything but SFX added after this point).
L *= duck; R *= duck; send *= duck

# --- SFX, in key, on the grid ---------------------------------------------
def whoosh(length=0.5):
    n = int(length * SR); t = np.arange(n) / SR
    nz = rng.standard_normal(n)
    e = (t / length) ** 2.2
    e[-int(0.06*SR):] *= np.linspace(1, 0, int(0.06*SR))
    s = onepole_lp(hp(nz, 400), 3500) * e
    return s
W = whoosh()
for tc in (4.0, 6.0, 10.0, 14.0, 17.5, 20.5, 23.5, 26.5, 30.0, 33.5, 37.0, 40.5, 43.5):
    add(W, tc - 0.5, gain=0.16, pan=0.0, rev=0.4)

def tick():
    n = int(0.05 * SR); t = np.arange(n) / SR
    return np.sin(2*np.pi*note(93)*t) * np.exp(-t / 0.008) + 0.3*rng.standard_normal(n)*np.exp(-t/0.002)
for tc in (0.5, 10.75, 15.5, 26.95, 30.65, 30.8, 34.0, 35.5, 37.75, 41.25):
    add(tick(), tc, gain=0.16, rev=0.15)
for tc in (27.25, 27.5, 27.75):
    add(tick(), tc, gain=0.08, pan=0.2, rev=0.1)

def boom():
    n = int(1.8 * SR); t = np.arange(n) / SR
    s = np.sin(2*np.pi*55*t) * np.exp(-t/0.6) + 0.5*np.sin(2*np.pi*110*t)*np.exp(-t/0.35)
    s += 0.25 * onepole_lp(rng.standard_normal(n), 2500) * np.exp(-t/0.4)
    s[:200] *= np.linspace(0, 1, 200)
    return s
for tc in (6.0, 43.5):
    add(boom(), tc, gain=0.42, rev=0.35)

# Soft bell notes on text reveals, chord tones of the bar they land in.
for tc, n_ in ((6.5, 76), (7.0, 79), (7.5, 81), (44.0, 72), (44.5, 76), (45.0, 79), (45.5, 83), (46.0, 84)):
    add(pluck(note(n_), 0.6), tc, gain=0.09, pan=0.15, rev=0.5)
for tc, n_ in ((17.9, 81), (21.05, 76), (31.15, 79), (41.3, 84)):
    add(pluck(note(n_), 0.6), tc, gain=0.07, rev=0.5)

# --- Reverb ----------------------------------------------------------------
irn = int(1.6 * SR)
ir_t = np.arange(irn) / SR
irL = rng.standard_normal(irn) * np.exp(-ir_t / 0.45)
irR = rng.standard_normal(irn) * np.exp(-ir_t / 0.45)
irL = onepole_lp(irL, 5000); irR = onepole_lp(irR, 5000)
def conv(x, ir):
    m = len(x) + len(ir)
    nfft = 1 << (m - 1).bit_length()
    y = np.fft.irfft(np.fft.rfft(x, nfft) * np.fft.rfft(ir, nfft), nfft)[: len(x)]
    return y
rv = 0.06
L += conv(send, irL) * rv
R += conv(send, irR) * rv

# --- Master: fade, glue, limit --------------------------------------------
t = np.arange(N) / SR
fade = np.clip((DUR - t) / 1.6, 0, 1) ** 1.5
fade_in = np.clip(t / 0.02, 0, 1)
L *= fade * fade_in; R *= fade * fade_in
peak = max(np.abs(L).max(), np.abs(R).max())
L /= peak; R /= peak
L = np.tanh(L * 1.25) / np.tanh(1.25) * 0.89
R = np.tanh(R * 1.25) / np.tanh(1.25) * 0.89
out = np.stack([L, R], 1)
pcm = (np.clip(out, -1, 1) * 32767).astype(np.int16)
with wave.open("music.wav", "wb") as w:
    w.setnchannels(2); w.setsampwidth(2); w.setframerate(SR)
    w.writeframes(pcm.tobytes())
print("ok", N / SR)
