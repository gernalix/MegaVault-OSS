"""Independent, fixed-size paired benchmark with known answers from real tools."""
import hashlib
import math
from pathlib import Path
import random
import resource
import subprocess
import tempfile
import time

PLAN = {
    'hypothesis': 'Distinguish empty standalone searches from execution errors',
    'unit': 'independent generated search file and tool invocation',
    'control': 'recorded nonzero exit is classified as error',
    'primary': 'paired difference in correct classifications',
    'secondary': ['false negatives', 'elapsed_seconds', 'cpu_seconds'],
    'min_effect': .10, 'alpha': .05, 'n': 120, 'seed': 648103,
    'quality': 'zero observed regressions on all cases, exact paired sign test',
    'stop': 'all 120 predefined independent units, no interim selection',
    'rollback': 'any failed sentinel or changed code disables activation',
    'limitations': 'balanced synthetic inputs; no inference to agent token savings',
}


def wilson(successes, n):
    if not n:
        return None, None
    z = 1.959963984540054
    p = successes / n
    center = (p + z*z/(2*n))/(1+z*z/n)
    radius = z*math.sqrt(p*(1-p)/n+z*z/(4*n*n))/(1+z*z/n)
    return max(0., center-radius), min(1., center+radius)


def evaluate(classifier, plan=PLAN, *, seconds=90):
    if type(plan['n']) is not int or plan['n'] <= 0 or plan['n'] % 5:
        raise ValueError('incomplete pilot design')
    if type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds <= 0:
        raise ValueError('invalid pilot budget')
    rng = random.Random(plan['seed'])
    kinds = ['empty', 'hit', 'missing', 'invalid', 'compound'] * (plan['n']//5)
    rng.shuffle(kinds)
    trials = []
    before = after = wins = losses = 0
    start, cpu = time.monotonic(), time.process_time()
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        for i, kind in enumerate(kinds):
            if time.monotonic()-start >= seconds:
                raise TimeoutError('fixed benchmark budget exceeded')
            tool = '/usr/bin/rg' if i % 2 else '/usr/bin/grep'
            target = root / str(i)
            token = hashlib.sha256(f"{plan['seed']}:{i}".encode()).hexdigest()
            target.write_text(token + '\n')
            query = token if kind == 'hit' else '[' if kind == 'invalid' else 'absent-' + token
            path = target if kind != 'missing' else root / ('missing-' + str(i))
            command = [tool, '-n', query, str(path)]
            import shlex
            recorded_command = shlex.join(command)
            if kind == 'compound':
                recorded_command += '; false'
                command = ['/bin/bash','-c',recorded_command]
            remaining = seconds - (time.monotonic()-start)
            if remaining <= 0:
                raise TimeoutError('fixed benchmark budget exceeded')
            executed = subprocess.run(command, capture_output=True, text=True, timeout=min(3, remaining))
            item = dict(command=recorded_command, exitCode=executed.returncode,
                        status='completed' if executed.returncode == 0 else 'failed',
                        aggregatedOutput=None if i % 2 == 0 else executed.stdout + executed.stderr)
            # Ground truth comes from the controlled file and case type.
            actual_error = kind in ('missing', 'invalid','compound')
            if executed.returncode != {'hit': 0, 'empty': 1, 'missing': 2, 'invalid': 2, 'compound': 1}[kind]:
                raise RuntimeError('unexpected fixture execution result')
            scores = {}
            arms = ['control', 'candidate']
            rng.shuffle(arms)
            for arm in arms:
                if time.monotonic()-start >= seconds:
                    raise TimeoutError('fixed benchmark budget exceeded')
                t = time.perf_counter_ns()
                predicted = item['exitCode'] != 0
                if arm == 'candidate' and classifier(item):
                    predicted = False
                if time.monotonic()-start >= seconds:
                    raise TimeoutError('fixed benchmark budget exceeded')
                scores[arm] = predicted == actual_error
                trials.append((str(i), arm, dict(kind=kind, correct=scores[arm],
                                  error=actual_error, predicted_error=predicted,
                                  evaluation_ns=time.perf_counter_ns()-t)))
            before += scores['control']
            after += scores['candidate']
            wins += scores['candidate'] and not scores['control']
            losses += scores['control'] and not scores['candidate']
    n = len(kinds)
    discordant = wins + losses
    p = min(1., 2 * sum(math.comb(discordant, j) for j in range(min(wins, losses)+1))/2**discordant)
    # Separate Wilson intervals for observed wins and regressions.
    lo, hi = wilson(wins, n)
    risk_lo, risk_hi = wilson(losses, n)
    elapsed = time.monotonic()-start
    if elapsed >= seconds or len(trials) != 2 * plan['n']:
        raise TimeoutError('incomplete pilot benchmark')
    return dict(n=n, before=before, after=after, wins=wins, losses=losses,
                effect=(wins-losses)/n, exact_p=p, win_rate_ci=[lo, hi],
                regression_rate_ci=[risk_lo, risk_hi],
                status='passed' if losses == 0 and (wins-losses)/n >= plan['min_effect'] and p < plan['alpha'] else 'inconclusive',
                elapsed_seconds=elapsed, cpu_seconds=time.process_time()-cpu,
                peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss,
                trials=trials)
