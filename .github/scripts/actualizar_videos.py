"""Actualiza videos.js con los Shorts más recientes del canal de YouTube.

Lo ejecuta GitHub Actions automáticamente (ver .github/workflows/videos-youtube.yml).
Solo toma los Shorts (no los videos largos), del más nuevo al más viejo.
Si YouTube no responde, no cambia nada y la página sigue con la lista anterior.
"""
import json, re, subprocess, sys, pathlib

CANAL = 'https://www.youtube.com/@atviajaporelmundo/shorts'
MAXIMO = 60  # cuántos Shorts mostrar en el carrusel
SALIDA = pathlib.Path(__file__).resolve().parents[2] / 'videos.js'

EMOJI = re.compile('[\U0001F000-\U0001FAFF\u2600-\u27BF\u2B00-\u2BFF\uFE0F\u200D\u203C\u2049\u20E3\U000E0000-\U000E007F]+')

def limpiar(t):
    t = EMOJI.sub('', t or '')
    t = re.sub(r'\s+', ' ', t).strip(' -|·:')
    if len(t) > 90:
        t = t[:87].rsplit(' ', 1)[0] + '…'
    t = re.sub(r'^([¡¿"\']*)(\w)', lambda m: m.group(1) + m.group(2).upper(), t)
    return t or 'Video de AT Viaja por el Mundo'

def obtener():
    r = subprocess.run(['yt-dlp', '-J', '--flat-playlist', '--playlist-end', str(MAXIMO), CANAL],
                       capture_output=True, text=True, timeout=300)
    if r.returncode != 0:
        print(r.stderr[-2000:]); return []
    data = json.loads(r.stdout)
    return [(e['id'], e.get('title', '')) for e in data.get('entries', []) if e.get('id')]

def escribir(videos):
    q = lambda s: s.replace('\\', '\\\\').replace("'", "\\'")
    filas = ',\n'.join(f"  {{ link: 'https://www.youtube.com/shorts/{i}', titulo: '{q(limpiar(t))}' }}" for i, t in videos)
    SALIDA.write_text(
        "/* =====================================================================\n"
        "   VIDEOS DE REDES — AT Viaja por el Mundo\n"
        "   ---------------------------------------------------------------------\n"
        "   ESTE ARCHIVO SE ACTUALIZA SOLO: cada 6 horas GitHub revisa los Shorts\n"
        "   del canal de YouTube @atviajaporelmundo y los pone aquí, del más\n"
        "   nuevo al más viejo. No hace falta editarlo a mano.\n"
        "   Para forzar una actualización: pestaña Actions del repositorio →\n"
        "   'Actualizar videos de YouTube' → Run workflow.\n"
        "   ===================================================================== */\n"
        "window.AT_VIDEOS = [\n" + filas + "\n];\n", encoding='utf-8')

if __name__ == '__main__':
    if len(sys.argv) > 1:  # prueba local: lista JSON [[id, titulo], ...]
        videos = json.loads(pathlib.Path(sys.argv[1]).read_text(encoding='utf-8'))
    else:
        videos = obtener()
    if len(videos) < 3:
        print('No se pudo leer el canal; se deja la lista anterior.'); sys.exit(0)
    escribir(videos)
    print(f'{len(videos)} Shorts en videos.js')
