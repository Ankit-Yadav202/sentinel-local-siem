"""Explainable prioritisation score. It is not a probability or validated clinical/statistical confidence."""
import math
BASE={'low':15,'medium':30,'high':50,'critical':65}
def score_alerts(alerts):
    base=max((BASE.get(a.severity.lower(),30) for a in alerts),default=0)
    distinct=len({a.rule_id for a in alerts})
    # Evidence windows can overlap. Do not sum their event counts as unique events.
    evidence=max((a.evidence_count for a in alerts),default=0)
    anomaly=max((float(a.group_data.get('anomaly_score',0)) for a in alerts),default=0)
    factors={'severity':base,'multiple_rules':min(15,5*max(0,distinct-1)),
      'event_volume':min(10,int(3*math.log2(max(1,evidence)))),
      'anomaly':round(10*anomaly),
      'attack_sequence':10 if any(a.group_data.get('sequence') for a in alerts) else 0}
    score=min(100,sum(factors.values()))
    severity='Critical' if score>=80 else 'High' if score>=60 else 'Medium' if score>=35 else 'Low'
    return score,severity,factors,anomaly
