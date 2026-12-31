# Django service

The Django project is the loopback-only HTTP layer for Sentinel Local. Start it from the project root with `python start.py web`, or start all supervised processes with `python start.py run`.

`settings.py` uses Django’s dummy database backend deliberately: application persistence is implemented by the locked JSON stores described in the root README. Do not run migrations.
