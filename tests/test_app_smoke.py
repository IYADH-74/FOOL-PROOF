"""UI regression test for app.py via Streamlit's AppTest -- no real browser needed.

Kept to a few focused scenarios: AppTest reruns the whole script on each
interaction, so this is slower than the unit tests above and shouldn't be
multiplied into many small cases.
"""

from __future__ import annotations

from pathlib import Path

from streamlit.testing.v1 import AppTest

APP_PATH = str(Path(__file__).resolve().parent.parent / "app.py")


def test_app_loads_without_exception():
    at = AppTest.from_file(APP_PATH, default_timeout=60)
    at.run()
    assert at.exception == []
    assert any("FoolProof" in b.value for b in at.title)
    assert len(at.toggle) == 1


def test_theme_toggle_flips_without_exception():
    at = AppTest.from_file(APP_PATH, default_timeout=60)
    at.run()
    assert at.exception == []

    current = at.toggle[0].value
    at.toggle[0].set_value(not current).run()
    assert at.exception == []
    assert at.toggle[0].value != current


def test_attack_button_runs_end_to_end():
    at = AppTest.from_file(APP_PATH, default_timeout=60)
    at.run()
    assert at.exception == []

    at.selectbox[0].set_value(0).run()
    assert at.exception == []

    attack_button = next(b for b in at.button if "Run the AI attacker against the baseline" in b.label)
    attack_button.click().run(timeout=120)
    assert at.exception == []
