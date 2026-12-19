/* Configuración del portal de asesores.
   googleClientId: el "ID de cliente" de Google Cloud (no es secreto).
   NUNCA pongas aquí la clave del motor de IA: esa la pega cada asesor en el portal. */
window.AT_CONFIG = {
  googleClientId: '601297478722-rau628nq54fmekgfm24hiucg8h0ofls1.apps.googleusercontent.com',
  claudeModel: 'claude-haiku-5-5',
  geminiModel: 'gemini-2.5-flash',
  lockMinutes: 15,          // bloqueo automático por inactividad
  copyFilesToDrive: true    // copia en Drive los PDF/imágenes que se descargan para el cliente
};
