"""Step 9.3b: the activity log. Never put passwords, tokens or code in the detail text."""
from sqlalchemy.orm import Session

from app.models import ActivityLog


def record(db: Session, user, action: str, target: str = "", detail: str = "") -> None:
    """Add one row. `user` may be None (for example a failed login)."""
    db.add(ActivityLog(
        user_id=getattr(user, "id", None), username=getattr(user, "username", "") or "",
        action=action, target=target[:100], detail=detail[:300]))
    db.commit()