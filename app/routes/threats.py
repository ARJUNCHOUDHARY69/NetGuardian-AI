from flask import Blueprint, render_template
from flask_login import current_user, login_required

from app.models.anomaly import AnomalyEvent
from app.models.asset_baseline import AssetBaseline
from app.services.net_diagnostics import detect_local_arp_conflicts, get_system_arp_entries

threats_bp = Blueprint('threats', __name__, url_prefix='/threats')


@threats_bp.route('/')
@login_required
def index():
    uid = current_user.id
    anomalies = (
        AnomalyEvent.query.filter_by(user_id=uid)
        .order_by(AnomalyEvent.acknowledged.asc(), AnomalyEvent.score.desc(), AnomalyEvent.created_at.desc())
        .all()
    )
    baselines = (
        AssetBaseline.query.filter_by(user_id=uid)
        .order_by(AssetBaseline.asset_kind.asc(), AssetBaseline.last_seen.desc())
        .all()
    )
    arp_entries = get_system_arp_entries()
    arp_conflicts = detect_local_arp_conflicts(arp_entries)

    stats = {
        'total': len(anomalies),
        'open': sum(1 for a in anomalies if not a.acknowledged),
        'critical': sum(1 for a in anomalies if not a.acknowledged and a.severity == 'Critical'),
        'ml_outliers': sum(1 for a in anomalies if a.event_type == 'ML_OUTLIER'),
        'spoof_events': sum(1 for a in anomalies if a.event_type in ('ARP_SPOOF', 'EVIL_TWIN')),
        'trusted_hosts': sum(1 for b in baselines if b.asset_kind == 'host'),
        'trusted_aps': sum(1 for b in baselines if b.asset_kind == 'ap'),
    }

    return render_template(
        'threats/index.html',
        anomalies=anomalies,
        baselines=baselines,
        arp_entries=arp_entries,
        arp_conflicts=arp_conflicts,
        stats=stats,
    )
