// ══════════════════════════════════════════════════════════════
// Función serverless de guardado centralizado (Netlify Blobs)
// ══════════════════════════════════════════════════════════════
// Guarda y lee la información de la app (tiendas, maestro, precios,
// patrones de consumo, historial, costos) en un almacén compartido
// en la nube, accesible desde cualquier computadora que entre a la
// misma URL de Netlify con la contraseña correcta.
//
// Protección: se exige el encabezado X-App-Secret con una de las
// contraseñas ya usadas para entrar a la app (ver _USERS_COMPRAS en
// el HTML). Puedes cambiar/agregar contraseñas válidas configurando
// la variable de entorno APP_SHARED_SECRETS en Netlify (Project
// configuration > Environment variables), separadas por coma.
// ══════════════════════════════════════════════════════════════
import { getStore } from '@netlify/blobs';

const DEFAULT_SECRETS = ['Cx#2024', 'Adm!n99'];
const VALID_SECRETS = new Set(
  (process.env.APP_SHARED_SECRETS
    ? process.env.APP_SHARED_SECRETS.split(',').map(s => s.trim()).filter(Boolean)
    : DEFAULT_SECRETS)
);

const ALLOWED_KEYS = new Set([
  'inv_maestro_v10',
  'inv_precios_v1',
  'inv_historial_v9',
  'inv_tiendas_v9',
  'inv_patrones_v1',
  'inv_costos_totales_negocio'
]);

function corsHeaders() {
  return {
    'Access-Control-Allow-Origin': '*',
    'Access-Control-Allow-Headers': 'Content-Type, X-App-Secret',
    'Access-Control-Allow-Methods': 'GET, POST, OPTIONS'
  };
}

function json(body, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { ...corsHeaders(), 'Content-Type': 'application/json' }
  });
}

export default async (req) => {
  if (req.method === 'OPTIONS') {
    return new Response(null, { status: 204, headers: corsHeaders() });
  }

  const secret = req.headers.get('x-app-secret') || '';
  if (!VALID_SECRETS.has(secret)) {
    return json({ error: 'No autorizado' }, 401);
  }

  const store = getStore('compras-data');
  const url = new URL(req.url);

  try {
    if (req.method === 'GET') {
      const key = url.searchParams.get('key');

      if (key) {
        if (!ALLOWED_KEYS.has(key)) return json({ error: 'Clave no permitida' }, 400);
        const value = await store.get(key);
        return json({ key, value: value ?? null });
      }

      // Sin "key": devolver TODO lo guardado de una sola vez (usado al iniciar la app)
      const result = {};
      for (const k of ALLOWED_KEYS) {
        result[k] = await store.get(k);
      }
      return json(result);
    }

    if (req.method === 'POST') {
      const body = await req.json();
      const { key, value } = body || {};
      if (!ALLOWED_KEYS.has(key)) return json({ error: 'Clave no permitida' }, 400);

      if (value === null || value === undefined) {
        await store.delete(key);
      } else {
        await store.set(key, value);
      }
      return json({ ok: true, key });
    }

    return json({ error: 'Método no permitido' }, 405);
  } catch (e) {
    return json({ error: e.message || 'Error interno' }, 500);
  }
};

export const config = { path: '/api/store' };
