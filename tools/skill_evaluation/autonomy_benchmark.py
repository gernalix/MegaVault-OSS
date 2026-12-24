"""Independent contract oracle. Archived commands never execute."""
from collections import Counter
import math
import random
import resource
import subprocess
import time

from .improvement_benchmark import wilson

# One predefined balanced experiment per rule; 3 comparisons, Bonferroni alpha.
PLAN=dict(n=96,seed=720541,alpha=.05/3,min_effect=.10,
          stop='fixed 96 cases per contract; no interim selection',
          primary='paired correctness of negative query classification',
          controls='real errors, successful queries, ambiguous/compound commands',
          rollback='disable if code/version changes or independent sentinel fails')


def fixture(rule, strata, rng, *, timeout=3):
    unit='fixture'+str(rng.randrange(10**8))+'.service'
    token=f'mvfixture{rng.randrange(10**12)}'
    if rule=='inactive-service-v1':
        # Known state labels independently specified; do not mutate real units.
        table={
            'negative':(f'systemctl --user status {unit}',3,' Active: inactive (dead)', 'inactive'),
            'real_error':(f'systemctl --user status {unit}',3,' Active: failed (Result: exit-code)',None),
            'success':(f'systemctl status {unit}',0,' Active: active (running)',None),
            'ambiguous':(f'systemctl restart {unit}',3,' Active: inactive (dead)',None),
        }
        command,code,output,expected=table[strata]
    elif rule=='absent-process-v1':
        # Execute a synthetic query with a random, otherwise nonexistent pattern.
        if strata=='negative':
            argv=['/usr/bin/pgrep','-f',token]
            expected='process_absent'
        elif strata=='real_error':
            argv=['/usr/bin/pgrep','--invalid-mv-fixture-option',token]
            expected=None
        elif strata=='success':
            argv=['/usr/bin/pgrep','-x','python3']
            expected=None
        else:
            return dict(command='pgrep -f '+token+'; false',exitCode=1,aggregatedOutput=None,status='failed'),None
        run=subprocess.run(argv,capture_output=True,text=True,timeout=timeout)
        if strata=='negative' and run.returncode!=1:
            raise RuntimeError('fixture process unexpectedly present')
        if strata=='real_error' and run.returncode==1:
            raise RuntimeError('fixture did not have expected error')
        if strata=='success' and run.returncode!=0:
            # Stable, independent positive example where service context differs.
            return dict(command='pgrep -x fixture',exitCode=0,aggregatedOutput='1',status='completed'),None
        command=' '.join(argv)
        # Native storage uses either null or string output.
        code=run.returncode
        output=run.stdout+run.stderr or None
    elif rule=='absent-command-v1':
        import shlex
        if strata=='negative':
            command='command -v '+token
            expected='command_absent'
        elif strata=='real_error':
            command='command -Z '+token
            expected=None
        elif strata=='success':
            command='command -v /usr/bin/true'
            expected=None
        else:
            return dict(command='command -v '+token+'; false',exitCode=1,aggregatedOutput=None,status='failed'),None
        run=subprocess.run(['/bin/bash','-c',command],capture_output=True,text=True,timeout=timeout)
        code,output=run.returncode,run.stdout+run.stderr or None
        if strata=='negative' and code!=1:
            raise RuntimeError('fixture command unexpectedly present')
        if strata=='real_error' and code==1:
            raise RuntimeError('fixture option did not fail as expected')
    else:
        raise ValueError('unknown contract')
    return dict(command=command,exitCode=code,aggregatedOutput=output,status='completed' if code==0 else 'failed'),expected


def evaluate(rule, classifier, *, seed=PLAN['seed'], n=PLAN['n'], seconds=90):
    if type(n) is not int or n <= 0 or n % 4:
        raise ValueError('incomplete contract design')
    if type(seconds) not in (int, float) or not math.isfinite(seconds) or seconds <= 0:
        raise ValueError('invalid benchmark budget')
    rng=random.Random(seed)
    types=['negative','real_error','success','ambiguous']*(n//4)
    rng.shuffle(types)
    counts=Counter()
    trials=[]
    start,cpu=time.monotonic(),time.process_time()
    for i,typ in enumerate(types):
        remaining=seconds-(time.monotonic()-start)
        if remaining <= 0:
            raise TimeoutError('contract benchmark budget exceeded')
        item,expected=fixture(rule,typ,rng,timeout=min(3,remaining))
        order=['control','candidate']
        rng.shuffle(order)
        scores={}
        for arm in order:
            if time.monotonic()-start>=seconds:
                raise TimeoutError('contract benchmark budget exceeded')
            value=classifier(item,rule) if arm=='candidate' else None
            if time.monotonic()-start>=seconds:
                raise TimeoutError('contract benchmark budget exceeded')
            scores[arm]=value==expected
            trials.append((str(i),arm,dict(stratum=typ,correct=scores[arm],expected=expected,observed=value)))
        counts['control']+=scores['control']
        counts['candidate']+=scores['candidate']
        counts['wins']+=scores['candidate'] and not scores['control']
        counts['losses']+=scores['control'] and not scores['candidate']
    wins,losses=counts['wins'],counts['losses']
    discordant=wins+losses
    p=min(1.,2*sum(math.comb(discordant,x) for x in range(min(wins,losses)+1))/2**discordant)
    effect=(wins-losses)/len(types)
    passed=losses==0 and counts['candidate']==len(types) and effect>=PLAN['min_effect'] and p<PLAN['alpha']
    elapsed=time.monotonic()-start
    if elapsed>=seconds or len(trials)!=2*n:
        raise TimeoutError('incomplete contract benchmark')
    return dict(n=len(types),before=counts['control'],after=counts['candidate'],wins=wins,losses=losses,
                effect=effect,exact_p=p,win_ci=wilson(wins,len(types)),regression_ci=wilson(losses,len(types)),
                status='passed' if passed else 'inconclusive',trials=trials,
                elapsed_seconds=elapsed,cpu_seconds=time.process_time()-cpu,
                peak_rss_kib=resource.getrusage(resource.RUSAGE_SELF).ru_maxrss)
