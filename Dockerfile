# Imagen reproducible de malpipe.
# El análisis dinámico se delega a un sandbox gestionado (tria.ge) vía API,
# así que este contenedor NO detona muestras: solo hace estático y orquesta.

FROM python:3.12-slim

# libmagic/libfuzzy opcionales; se instalan solo si activas ssdeep.
# RUN apt-get update && apt-get install -y --no-install-recommends libfuzzy2 \
#     && rm -rf /var/lib/apt/lists/*

WORKDIR /app
# .dockerignore deja fuera .env (claves), samples/ (malware) y reports/
COPY . /app

# pip antes que nada: python:3.12-slim trae pip 25.0.1, y el certifi interno
# de pip anterior a 26.2.2 aún confía en las CA de eMudhra retiradas de
# urgencia (CVE-2026-133949). Con el pip nuevo, las dependencias ya se bajan
# con el almacén de confianza actualizado.
# full = yara-python: sin él, la imagen no ejecutaba ninguna regla YARA.
# -c fija cada dependencia a la versión exacta de requirements-imagen.txt.
RUN python -m pip install --no-cache-dir --upgrade "pip>=26.2.2" \
    && pip install --no-cache-dir -c requirements-imagen.txt ".[web,full]"

# Usuario sin privilegios
RUN useradd -m analyst
USER analyst

# Muestras entran por /samples, informes salen por /reports (monta volúmenes)
ENTRYPOINT ["malpipe"]
CMD ["--help"]
