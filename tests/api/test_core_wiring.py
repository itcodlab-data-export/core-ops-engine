"""The kill-switch ports plug into the real outbox and EAC (real Postgres)."""
from api.auth import AuthConfig
from api.control_plane import create_app
from api.ports import ControlServices
from core_os import outbox

from .conftest import ENV, client_for
from .fakes import Audit


class RealKillSwitch:
    def __init__(self, db):
        self.db, self.audit = db, Audit()

    def set(self, engaged, intent):
        outbox.set_kill_switch(self.db, engaged)
        return self.audit.write(intent)


class RealPush:
    def __init__(self, db, eac):
        self.db, self.eac = db, eac

    def push(self):
        return not outbox.run_once(self.db, self.eac).failed


def test_kill_switch_reaches_the_eac_and_survives_an_outage(db, eac):
    app = create_app(ControlServices(kill_switch=RealKillSwitch(db), sync_push=RealPush(db, eac)),
                     AuthConfig.from_env(ENV))
    admin = client_for(app, "ADMIN")
    eac.fault = "unreachable"
    r = admin.post("/kill-switch", json={"engaged": True, "reason": "drill"})
    assert r.json()["sync"] == "PENDING_RETRY" and eac.state.kill_switch is False
    eac.fault = None
    outbox.run_once(db, eac)  # the stored event is delivered by the next run
    assert eac.state.kill_switch is True
    assert admin.post("/kill-switch", json={"engaged": False, "reason": "drill over"}).json()["sync"] == "PUSHED"
    assert eac.state.kill_switch is False
