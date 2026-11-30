"""Lo que suma YARA en el veredicto depende de la gravedad de la regla."""
from __future__ import annotations

import pytest

from malpipe.enrich.verdict import score_report
from malpipe.models import Report, YaraMatch


@pytest.mark.parametrize("gravedades, puntos", [
    (["low"], 5),
    (["low", "medium"], 12),       # cuenta la mas grave, no la suma
    (["high", "low", "medium"], 20),
    (["info"], 0),                 # EICAR: se ve en YARA pero no suma
    ([None], 20),                  # regla sin severity: como antes
])
def test_yara_suma_segun_la_regla_mas_grave(gravedades, puntos):
    r = Report()
    r.static.yara = [YaraMatch(rule=f"R{i}", meta={} if g is None else {"severity": g})
                     for i, g in enumerate(gravedades)]
    score_report(r)
    assert r.score == puntos
    assert any(x.startswith(f"+{puntos} YARA") for x in r.reasons) == (puntos > 0)
