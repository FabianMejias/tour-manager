const express = require('express');
const helmet = require('helmet');
const path = require('path');
const { Pool } = require('pg');

const app = express();
app.set("trust proxy", 1);
app.use(express.json({ limit: '2mb' }));
// ============================================================
// TOUR MANAGER - AUTENTICACION Y PERMISOS
// ============================================================
const bcrypt = require('bcryptjs');
const session = require('express-session');

app.use(session({
  secret: process.env.SESSION_SECRET || 'CHANGE-THIS-SESSION-SECRET',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production'
  }
}));

const TM_PERMISSIONS = [
  'dashboard.view',
  'clients.view','clients.create','clients.edit','clients.delete',
  'suppliers.view','suppliers.create','suppliers.edit','suppliers.delete',
  'sellers.view','sellers.create','sellers.edit','sellers.delete',
  'tours.view','tours.create','tours.edit','tours.delete',
  'purchase_orders.view','purchase_orders.create','purchase_orders.edit','purchase_orders.delete','purchase_orders.correct_invoiced',
  'sales.view','sales.create','sales.edit','sales.delete','sales.receive',
  'payments.view','payments.create','payments.edit','payments.delete',
  'other_sales.view','other_sales.create','other_sales.receive','other_sales.cancel',
  'reports.service_dates.view',
  'reports.sellers.view',
  'reports.sales_analysis.view',
  'reports.best_sellers.view',
  'users.view','users.create','users.edit','users.delete',
  'settings.view','settings.edit'
];

app.get('/api/auth/status', async (req,res)=>{
  try {
    const r=await pool.query('SELECT COUNT(*)::int AS count FROM users');
    res.json({userCount:r.rows[0].count, authenticated:!!req.session.user, user:req.session.user||null});
  } catch(e){ res.status(500).json({error:'No fue posible consultar el estado de autenticación.'}); }
});

app.post('/api/auth/bootstrap', async (req,res)=>{
  try {
    const count=await pool.query('SELECT COUNT(*)::int AS count FROM users');
    if(count.rows[0].count!==0) return res.status(409).json({error:'Ya existe un usuario. Utiliza el inicio de sesión.'});
    const {name,email,password}=req.body||{};
    if(!name||!email||!password||String(password).length<8) return res.status(400).json({error:'Nombre, correo y una contraseña de al menos 8 caracteres son obligatorios.'});
    const hash=await bcrypt.hash(String(password),12);
    const r=await pool.query(`INSERT INTO users(name,email,password_hash,role,active) VALUES($1,$2,$3,'admin',true) RETURNING id,name,email,role,active`,[String(name).trim(),String(email).trim().toLowerCase(),hash]);
    req.session.user=r.rows[0];
    res.status(201).json({user:r.rows[0]});
  } catch(e){ res.status(500).json({error:'No fue posible crear el administrador inicial.'}); }
});

app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};
    if (!email || !password) return res.status(400).json({ error: 'Correo y contraseña son obligatorios.' });
    const r = await pool.query(
      'SELECT id,name,email,password_hash,role,active FROM users WHERE lower(email)=lower($1) LIMIT 1',
      [String(email).trim()]
    );
    if (!r.rows.length || !r.rows[0].active) return res.status(401).json({ error: 'Credenciales inválidas.' });
    const u = r.rows[0];
    if (!(await bcrypt.compare(String(password), u.password_hash))) {
      return res.status(401).json({ error: 'Credenciales inválidas.' });
    }
    req.session.user = { id: u.id, name: u.name, email: u.email, role: u.role };
    res.json({ user: req.session.user });
  } catch (e) {
    res.status(500).json({ error: 'No fue posible iniciar sesión.' });
  }
});

app.post('/api/auth/logout', (req, res) => {
  req.session.destroy(() => res.json({ ok: true }));
});

app.get('/api/auth/me', async (req, res) => {
  if (!req.session.user) return res.status(401).json({ authenticated: false });
  const r = await pool.query(
    'SELECT id,name,email,role,active FROM users WHERE id=$1 LIMIT 1',
    [req.session.user.id]
  );
  if (!r.rows.length || !r.rows[0].active) {
    return req.session.destroy(() => res.status(401).json({ authenticated: false }));
  }
  res.json({ authenticated: true, user: r.rows[0] });
});

app.get('/api/auth/permissions', async (req, res) => {
  if (!req.session.user) return res.status(401).json({ error: 'No autenticado.' });
  if (req.session.user.role === 'admin') return res.json({ permissions: [...TM_PERMISSIONS,...(await tmRateIsOwner(pool,req.session.user.id)?[TM_RATE_IMPORT_PERMISSION]:[])] });
  const r = await pool.query(
    'SELECT permission FROM user_permissions WHERE user_id=$1 AND allowed=true ORDER BY permission',
    [req.session.user.id]
  );
  res.json({ permissions: r.rows.map(x => x.permission) });
});

// Initial user administration endpoints.
// They are intentionally protected by the admin role while the UI is being completed.
app.get('/api/users', async (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') return res.status(403).json({ error: 'Acceso denegado.' });
  const r = await pool.query(
    'SELECT id,name,email,role,active,created_at,updated_at FROM users ORDER BY name'
  );
  res.json({ users: r.rows });
});

app.post('/api/users', async (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') return res.status(403).json({ error: 'Acceso denegado.' });
  const { name, email, password, role='user', active=true } = req.body || {};
  if (!name || !email || !password) return res.status(400).json({ error: 'Nombre, correo y contraseña son obligatorios.' });
  const hash = await bcrypt.hash(String(password), 12);
  try {
    const r = await pool.query(
      `INSERT INTO users(name,email,password_hash,role,active)
       VALUES($1,$2,$3,$4,$5)
       RETURNING id,name,email,role,active,created_at`,
      [String(name).trim(), String(email).trim().toLowerCase(), hash, role, !!active]
    );
    res.status(201).json({ user: r.rows[0] });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Ese correo ya está registrado.' });
    res.status(500).json({ error: 'No fue posible crear el usuario.' });
  }
});

app.patch('/api/users/:id', async (req, res) => {
  if (!req.session.user || req.session.user.role !== 'admin') return res.status(403).json({ error: 'Acceso denegado.' });
  const { name, email, role, active, password } = req.body || {};
  const fields = [], vals = [];
  if (name !== undefined) { fields.push(`name=$${vals.length+1}`); vals.push(String(name).trim()); }
  if (email !== undefined) { fields.push(`email=$${vals.length+1}`); vals.push(String(email).trim().toLowerCase()); }
  if (role !== undefined) { fields.push(`role=$${vals.length+1}`); vals.push(role); }
  if (active !== undefined) { fields.push(`active=$${vals.length+1}`); vals.push(!!active); }
  if (password) { fields.push(`password_hash=$${vals.length+1}`); vals.push(await bcrypt.hash(String(password),12)); }
  if (!fields.length) return res.status(400).json({ error: 'No hay cambios.' });
  vals.push(req.params.id);
  try {
    const r = await pool.query(
      `UPDATE users SET ${fields.join(', ')}, updated_at=NOW() WHERE id=$${vals.length}
       RETURNING id,name,email,role,active,updated_at`,
      vals
    );
    if (!r.rows.length) return res.status(404).json({ error: 'Usuario no encontrado.' });
    res.json({ user: r.rows[0] });
  } catch (e) {
    if (e.code === '23505') return res.status(409).json({ error: 'Ese correo ya está registrado.' });
    res.status(500).json({ error: 'No fue posible actualizar el usuario.' });
  }
});

app.get('/api/users/:id/permissions', async (req,res) => {
  if (!req.session.user || req.session.user.role !== 'admin') return res.status(403).json({error:'Acceso denegado.'});
  const r = await pool.query(
    'SELECT permission,allowed FROM user_permissions WHERE user_id=$1 ORDER BY permission',
    [req.params.id]
  );
  res.json({permissions:r.rows});
});

app.put('/api/users/:id/permissions', async (req,res) => {
  if (!req.session.user || req.session.user.role !== 'admin') return res.status(403).json({error:'Acceso denegado.'});
  const permissions = Array.isArray(req.body?.permissions) ? req.body.permissions : [];
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    const old = await client.query('SELECT permission,allowed FROM user_permissions WHERE user_id=$1',[req.params.id]);
    const oldMap = Object.fromEntries(old.rows.map(x=>[x.permission,x.allowed]));
    await client.query('DELETE FROM user_permissions WHERE user_id=$1',[req.params.id]);
    for (const p of TM_PERMISSIONS) {
      const allowed = permissions.includes(p);
      await client.query(
        `INSERT INTO user_permissions(user_id,permission,allowed)
         VALUES($1,$2,$3)`,
        [req.params.id,p,allowed]
      );
      if (oldMap[p] !== allowed) {
        await client.query(
          `INSERT INTO user_permission_audit(changed_by,user_id,permission,old_allowed,new_allowed)
           VALUES($1,$2,$3,$4,$5)`,
          [req.session.user.id,req.params.id,p,oldMap[p] ?? false,allowed]
        );
      }
    }
    await client.query('COMMIT');
    res.json({ok:true});
  } catch(e) {
    await client.query('ROLLBACK');
    res.status(500).json({error:'No fue posible guardar los permisos.'});
  } finally {
    client.release();
  }
});


// ============================================================
// ORDENES DE COMPRA - OPERACIONES INDIVIDUALES / MULTIUSUARIO
// ============================================================

async function tmHasPermission(req, permission) {
  if (!req.session.user) return false;
  if (req.session.user.role === 'admin') return true;

  const r = await pool.query(
    'SELECT 1 FROM user_permissions WHERE user_id=$1 AND permission=$2 AND allowed=true LIMIT 1',
    [req.session.user.id, permission]
  );

  return r.rows.length > 0;
}



function tmOCScaled(v,min,max,label){
 if(v===null||v===undefined||v===''||typeof v==='boolean'||!['string','number'].includes(typeof v))throw tmCorrectionError(label+' inválido.',400);
 const n=Number(v);
 if(!Number.isFinite(n)||n<min||n>max||Math.abs(n*100-Math.round(n*100))>1e-5)throw tmCorrectionError(label+' inválido. Use hasta dos decimales.',400);
 return Math.round(n*100);
}
function tmOCLineCents(q,p){return Number((BigInt(Math.round(Number(q)*100))*BigInt(Math.round(Number(p)*100))+50n)/100n);}
function tmOCPercentCents(c,p){return Number((BigInt(c)*BigInt(Math.round(Number(p)*100))+5000n)/10000n);}
function tmOCMoneyCents(n){if(!Number.isSafeInteger(n)||n<0||n>99999999999999)throw tmCorrectionError('El importe excede el límite permitido.',400);return n/100;}
function tmOCSaleTotals(lines,discount,taxRate){
 const cents=lines.reduce((a,x)=>a+tmOCLineCents(x.quantity,x.unitPrice),0);
 tmOCMoneyCents(cents);
 const disc=tmOCPercentCents(cents,discount),taxable=cents-disc,tax=tmOCPercentCents(taxable,taxRate);
 return {subtotal:tmOCMoneyCents(cents),discountAmount:tmOCMoneyCents(disc),taxableAmount:tmOCMoneyCents(taxable),tax:tmOCMoneyCents(tax),total:tmOCMoneyCents(taxable+tax)};
}
function tmOCCostLine(raw,rate){
 const quantity=tmOCScaled(raw.quantity,.01,100000,'Cantidad')/100,unitCost=tmOCScaled(raw.unitCost,0,100000000,'Costo')/100;
 if(![0,13].includes(rate))throw tmCorrectionError('IVA del proveedor inválido.',400);
 const sub=tmOCLineCents(quantity,unitCost),tax=tmOCPercentCents(sub,rate);
 return {quantity,unitCost,subtotal:tmOCMoneyCents(sub),taxRate:rate,taxAmount:tmOCMoneyCents(tax),total:tmOCMoneyCents(sub+tax)};
}
async function tmOCProtectPaid(c,old,d,cost){
 const paid=old.payment_status==='Pagado'||(await c.query('SELECT 1 FROM payment_purchase_orders WHERE purchase_order_id=$1 LIMIT 1',[old.id])).rows.length>0;
 if(paid&&(old.supplier_id!==d.supplierId||(old.currency||'USD')!==d.currency||Number(old.tax_rate)!==cost.taxRate||!tmCorrectionSameMoney(old.subtotal,cost.subtotal)||!tmCorrectionSameMoney(old.tax_amount,cost.taxAmount)||!tmCorrectionSameMoney(old.total,cost.total)))throw tmCorrectionError('Esta OC ya fue pagada. No puede cambiar proveedor, moneda, IVA ni importes del costo. Concilie primero el pago.',409);
}

function tmOCQuote(d,items){
 if(d.customerTaxRate==null)throw tmCorrectionError('Actualice la pantalla: falta el IVA de venta.',400);
 const taxRate=Number(d.customerTaxRate),discount=tmOCScaled(d.customerDiscount??0,0,100,'Descuento')/100;
 if(![0,13].includes(taxRate)||d.currency!=='USD')throw tmCorrectionError('Revise moneda USD e IVA de venta.',400);
 if(!Array.isArray(items)||!items.length||items.length>100)throw tmCorrectionError('Ingrese de 1 a 100 servicios.',400);
 const lines=items.map(x=>{
  if(!x.tourId)throw tmCorrectionError('Seleccione un servicio válido.',400);
  return {tourId:x.tourId,quantity:tmOCScaled(x.quantity,.01,100000,'Cantidad')/100,unitPrice:tmOCScaled(x.unitSalePrice,.01,100000000,'Precio de venta')/100};
 });
 tmOCSaleTotals(lines,discount,taxRate);
 return {taxRate,lines,discount};
}
async function tmOCSaveQuote(c,id,quote,actor){
 const old=(await c.query('SELECT customer_quote FROM purchase_orders WHERE id=$1',[id])).rows[0]?.customer_quote||null;
 const changed=await c.query('UPDATE purchase_orders SET customer_quote=$1::jsonb WHERE id=$2 AND customer_quote IS DISTINCT FROM $1::jsonb',[JSON.stringify(quote),id]);
 if(!changed.rowCount)return;
 await c.query('INSERT INTO oc_customer_quote_audit(order_id,actor_id,before_state,after_state) VALUES($1,$2,$3::jsonb,$4::jsonb)',[id,actor,JSON.stringify(old),JSON.stringify(quote)]);
}
async function tmOCPrepareQuote(){
 await pool.query('ALTER TABLE purchase_orders ADD COLUMN IF NOT EXISTS customer_quote JSONB');
 await pool.query('CREATE TABLE IF NOT EXISTS oc_customer_quote_audit(id BIGSERIAL PRIMARY KEY,order_id UUID NOT NULL,actor_id UUID NOT NULL,changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),before_state JSONB,after_state JSONB NOT NULL)');
}
function tmOCValidateInvoice(quote,sale){
 if(!quote)return;
 const items=Array.isArray(sale.items)?sale.items:[];
 if(Number(sale.discount||0)!==Number(quote.discount||0)||Number(sale.taxRate)!==quote.taxRate||items.length!==quote.lines.length||quote.lines.some((x,i)=>x.tourId!==items[i]?.tourId||x.quantity!==Number(items[i]?.quantity)||x.unitPrice!==Number(items[i]?.unitPrice)))
  throw tmCorrectionError('La factura debe coincidir con el precio pactado y el IVA de la OC. Corrija primero la OC.',409);
}

app.post('/api/purchase-orders', async (req, res) => {
  if (!req.session.user)
    return res.status(401).json({ error: 'No autenticado.' });

  if (!(await tmHasPermission(req, 'purchase_orders.create')))
    return res.status(403).json({ error: 'No tiene permiso para crear órdenes de compra.' });

  const d = req.body || {};

  const incomingItems =
    Array.isArray(d.items) && d.items.length
      ? d.items
      : [{
          tourId: d.tourId,
          description: '',
          quantity: d.pax || 1,
          unitCost: d.unitCost || 0
        }];

  if (
    !d.clientId ||
    !d.supplierId ||
    !d.sellerId ||
    !d.customerName ||
    !d.serviceDate ||
    !incomingItems.length ||
    incomingItems.some(item => !item.tourId)
  ) {
    return res.status(400).json({
      error: 'Faltan datos obligatorios de la orden de compra.'
    });
  }

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    // Reservar consecutivo de OC de forma atómica.
    // Se toma el mayor valor entre la secuencia y las OCs existentes
    // para evitar desincronizaciones de consecutivos.
    const ocSeq = await client.query(`
      SELECT current_value
      FROM sequences
      WHERE code='OC'
      FOR UPDATE
    `);

    const maxOc = await client.query(`
      SELECT COALESCE(
        MAX(CAST(SUBSTRING(number FROM 4) AS INTEGER)),
        0
      ) AS max_number
      FROM purchase_orders
      WHERE number ~ '^OC-[0-9]+$'
    `);

    const nextOc = Math.max(
      Math.max(Number(ocSeq.rows[0]?.current_value || 0), 4699),
      Number(maxOc.rows[0]?.max_number || 0)
    ) + 1;

    await client.query(`
      INSERT INTO sequences(code,current_value)
      VALUES('OC',$1)
      ON CONFLICT(code)
      DO UPDATE SET current_value=EXCLUDED.current_value
    `, [nextOc]);

    // Reservar consecutivo de operación de forma atómica.
    // OP puede estar relacionado con ventas u OCs, por lo que
    // se toma el mayor valor existente en ambas tablas.
    const opSeq = await client.query(`
      SELECT current_value
      FROM sequences
      WHERE code='OP'
      FOR UPDATE
    `);

    const maxOp = await client.query(`
      SELECT GREATEST(
        COALESCE((
          SELECT MAX(CAST(SUBSTRING(operation_number FROM 4) AS INTEGER))
          FROM purchase_orders
          WHERE operation_number ~ '^OP-[0-9]+$'
        ),0),
        COALESCE((
          SELECT MAX(CAST(SUBSTRING(operation_number FROM 4) AS INTEGER))
          FROM sales
          WHERE operation_number ~ '^OP-[0-9]+$'
        ),0)
      ) AS max_number
    `);

    const nextOp = Math.max(
      Math.max(Number(opSeq.rows[0]?.current_value || 0), 4699),
      Number(maxOp.rows[0]?.max_number || 0)
    ) + 1;

    await client.query(`
      INSERT INTO sequences(code,current_value)
      VALUES('OP',$1)
      ON CONFLICT(code)
      DO UPDATE SET current_value=EXCLUDED.current_value
    `, [nextOp]);

    const number = 'OC-' + String(nextOc).padStart(6, '0');
    const operationNumber = 'OP-' + String(nextOp).padStart(6, '0');
    const id = d.id || require('crypto').randomUUID();

    // ============================================================
    // SERVICIOS Y TARIFAS VIGENTES PARA OC NUEVA
    // ============================================================
    // Una OC puede contener uno o varios servicios.
    //
    // Cada línea consulta su propia tarifa utilizando:
    // TOUR + FECHA DEL SERVICIO.
    //
    // Si no existe tarifa vigente, se conserva el costo recibido.
    // Todo se procesa dentro de la misma transacción.
    // ============================================================

    const processedItems = [];

    for (const rawItem of incomingItems) {

      const quantity = Number(rawItem.quantity || 0);

      if (!Number.isFinite(quantity) || quantity <= 0) {
        const err = new Error(
          'La cantidad de cada servicio debe ser mayor que cero.'
        );
        err.code = 'INVALID_ITEM_QUANTITY';
        throw err;
      }

      const tourResult = await client.query(`
        SELECT id, name
        FROM tours
        WHERE id=$1
        LIMIT 1
      `, [rawItem.tourId]);

      if (!tourResult.rows.length) {
        const err = new Error(
          'Uno de los servicios seleccionados no existe.'
        );
        err.code = 'TOUR_NOT_FOUND';
        throw err;
      }

      const tour = tourResult.rows[0];

      let unitCost = Number(rawItem.unitCost || 0);

      const rateResult = await client.query(`
        SELECT
          id,
          cost,
          sale_price,
          valid_from,
          valid_to
        FROM tour_rates
        WHERE tour_id=$1
          AND active=TRUE
          AND valid_from <= $2::date
          AND valid_to >= $2::date
        ORDER BY valid_from DESC
        LIMIT 1
      `, [
        rawItem.tourId,
        d.serviceDate
      ]);

      // El costo acordado en pantalla es autoritativo; no sustituirlo al guardar.
      if(rawItem.unitCost==null||rawItem.unitCost==='')throw tmCorrectionError('Ingrese el costo negociado.',400);

      if (!Number.isFinite(unitCost) || unitCost < 0) {
        const err = new Error(
          'El costo de uno de los servicios no es válido.'
        );
        err.code = 'INVALID_ITEM_COST';
        throw err;
      }

      const {taxRate,subtotal,taxAmount,total}=tmOCCostLine(rawItem,Number(d.taxRate??13));

      processedItems.push({
        id: require('crypto').randomUUID(),
        tourId: tour.id,
        description:
          String(rawItem.description || '').trim() ||
          String(tour.name || '').trim(),
        quantity,
        unitCost,
        subtotal,
        taxRate,
        taxAmount,
        total
      });
    }

    const quote=tmOCQuote(d,incomingItems);
    const firstItem = processedItems[0];

    const finalPassengers = processedItems.reduce(
      (sum, item) => sum + item.quantity,
      0
    );

    const finalSubtotal = processedItems.reduce(
      (sum, item) => sum + item.subtotal,
      0
    );

    const finalTaxAmount = processedItems.reduce(
      (sum, item) => sum + item.taxAmount,
      0
    );

    const finalTotal = processedItems.reduce(
      (sum, item) => sum + item.total,
      0
    );

    tmOCMoneyCents(Math.round(finalSubtotal*100));tmOCMoneyCents(Math.round(finalTotal*100));
    const finalTaxRate = Number(d.taxRate ?? 13);

    // Compatibilidad con la estructura histórica.
    // La primera línea permanece como referencia en los campos legacy,
    // mientras los totales representan la OC completa.
    const headerTourId = firstItem.tourId;
    const headerUnitCost = firstItem.unitCost;


    const r = await client.query(`
      INSERT INTO purchase_orders(
        id,
        number,
        operation_number,
        client_id,
        supplier_id,
        seller_id,
        tour_id,
        client_name,
        issue_date,
        service_date,
        service_time,
        pickup_place,
        drop_off,
        passengers,
        unit_cost,
        subtotal,
        tax_rate,
        tax_amount,
        total,
        currency,
        notes,
        payment_status,
        payment_date,
        payment_receipt,
        sale_id
      )
      VALUES(
        $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,
        $14,$15,$16,$17,$18,$19,$20,$21,$22,$23,$24,$25
      )
      RETURNING *
    `, [
      id,
      number,
      operationNumber,
      d.clientId,
      d.supplierId,
      d.sellerId,
      headerTourId,
      String(d.customerName).trim(),
      d.issueDate || new Date().toISOString().slice(0,10),
      d.serviceDate,
      d.time || null,
      d.place || null,
      d.dropOff || null,
      finalPassengers,
      headerUnitCost,
      finalSubtotal,
      finalTaxRate,
      finalTaxAmount,
      finalTotal,
      d.currency || 'USD',
      d.notes || null,
      'Pendiente',
      null,
      null,
      null
    ]);

    for (const [itemIndex, item] of processedItems.entries()) {
      await client.query(`
        INSERT INTO purchase_order_items(
          id,
          purchase_order_id,
          tour_id,
          description,
          quantity,
          unit_cost,
          subtotal,
          tax_rate,
          tax_amount,
          total,
          position,
          active
        )
        VALUES(
          $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,TRUE
        )
      `, [
        item.id,
        id,
        item.tourId,
        item.description,
        item.quantity,
        item.unitCost,
        item.subtotal,
        item.taxRate,
        item.taxAmount,
        item.total,
        itemIndex
      ]);
    }

    await tmOCSaveQuote(client,id,quote,req.session.user.id);
    r.rows[0].customer_quote=quote;
    await client.query('COMMIT');

    res.status(201).json({
      order: r.rows[0],
      items: processedItems
    });

  } catch (e) {
    await client.query('ROLLBACK');
    console.error('Error creando OC:', e);

    if (e.code === '23505')
      return res.status(409).json({
        error: 'El consecutivo de la OC u operación ya existe. Intente nuevamente.'
      });

    res.status(e.httpStatus||500).json({
      error: e.httpStatus?e.message:'No fue posible crear la orden de compra.'
    });

  } finally {
    client.release();
  }
});



const tmCorrectionCrypto=require('crypto');
function tmCorrectionError(message,httpStatus=409){const e=new Error(message);e.httpStatus=httpStatus;return e;}
function tmCorrectionDate(v){return v instanceof Date?v.toISOString().slice(0,10):String(v||'').slice(0,10);}
function tmCorrectionRound(v){return Math.round((Number(v)+Number.EPSILON)*100)/100;}
function tmCorrectionSameMoney(a,b){return tmCorrectionRound(a)===tmCorrectionRound(b);}
function tmCorrectionLinesMatch(a,b){return a.length===b.length&&a.every((l,i)=>l.tour_id&&l.tour_id===b[i]?.tourId&&Number(l.quantity)===Number(b[i]?.quantity));}
async function tmCorrectionAccess(client,userId,permission){
 const r=await client.query("SELECT u.role,u.active,EXISTS(SELECT 1 FROM user_permissions p WHERE p.user_id=u.id AND p.permission=$2 AND p.allowed=true) AS allowed FROM users u WHERE u.id=$1",[userId,permission]);
 const u=r.rows[0];return !!(u?.active&&(u.role==='admin'||u.allowed));
}
async function tmCorrectionFindSale(client,o){
 const r=await client.query("SELECT * FROM sales WHERE id=$1 OR (operation_number=$2 AND $2 IS NOT NULL) ORDER BY id FOR UPDATE",[o.sale_id||null,o.operation_number||null]);
 if(r.rows.length>1||(o.sale_id&&(!r.rows.length||r.rows[0].id!==o.sale_id))||(r.rows.length&&r.rows[0].operation_number!==o.operation_number))throw tmCorrectionError('La OC tiene vínculos de factura inconsistentes. Requiere revisión administrativa.');
 return r.rows[0]||null;
}
async function tmCorrectionSnapshot(client,o,sale){
 const orderItems=(await client.query("SELECT * FROM purchase_order_items WHERE purchase_order_id=$1 AND active=TRUE ORDER BY position,created_at,id FOR UPDATE",[o.id])).rows;
 const saleItems=(await client.query("SELECT * FROM sale_items WHERE sale_id=$1 AND active=TRUE ORDER BY position,created_at,id FOR UPDATE",[sale.id])).rows;
 const paid=o.payment_status==='Pagado'||!!(await client.query("SELECT 1 FROM payment_purchase_orders WHERE purchase_order_id=$1 LIMIT 1",[o.id])).rows.length;
 const data={order:o,sale,orderItems,saleItems,paid};
 return {...data,version:tmCorrectionCrypto.createHash('sha256').update(JSON.stringify(data)).digest('hex')};
}
function tmCorrectionBuild(d,before){
 const reason=String(d.reason||'').trim(),order=d.order||{},sale=before.sale;
 if(reason.length<5||reason.length>2000)throw tmCorrectionError('Ingrese un motivo de 5 a 2000 caracteres.',400);
 const raw=Array.isArray(order.items)&&order.items.length?order.items:[{tourId:order.tourId,quantity:order.pax,unitCost:order.unitCost}];
 const prices=d.prices;
 if(!Array.isArray(prices)||prices.length!==raw.length||raw.length>100)throw tmCorrectionError('Revise los precios de todos los servicios.',400);
 if(!order.clientId||!order.supplierId||!order.sellerId||!String(order.customerName||'').trim()||!/^\d{4}-\d{2}-\d{2}$/.test(order.serviceDate||'')||!Number.isFinite(Date.parse(order.serviceDate))||order.currency!=='USD')throw tmCorrectionError('Revise cliente, proveedor, vendedor, fecha y moneda USD.',400);
 const taxRate=Number(order.taxRate),saleTax=Number(d.customerTaxRate??sale.tax_rate),discount=tmOCScaled(d.customerDiscount??sale.discount_percent??0,0,100,'Descuento')/100;
 if(![0,13].includes(taxRate)||![0,13].includes(saleTax)||!Number.isFinite(discount)||discount<0||discount>100)throw tmCorrectionError('Revise impuestos y descuento existentes.',400);
 const valid=(x,min,max=100000000)=>Number.isFinite(x)&&x>=min&&x<=max;
 const lines=raw.map((x,i)=>{
  const q=Number(x.quantity),cost=Number(x.unitCost),price=Number(prices[i]);
  if(!x.tourId||x.unitCost==null||x.unitCost===''||!valid(q,.01,100000)||!valid(cost,0)||!valid(price,.01)||tmCorrectionRound(q)!==q||tmCorrectionRound(cost)!==cost||tmCorrectionRound(price)!==price)throw tmCorrectionError('Cantidad, costo o precio inválido. Use hasta dos decimales.',400);
  const v=tmOCCostLine({quantity:q,unitCost:cost},taxRate);
  return {tourId:x.tourId,quantity:q,unitCost:cost,unitPrice:price,costSubtotal:v.subtotal,costTax:v.taxAmount,costTotal:v.total,saleSubtotal:tmOCMoneyCents(tmOCLineCents(q,price)),position:i};
 });
 const sum=k=>tmCorrectionRound(lines.reduce((a,x)=>a+x[k],0));
 const subtotal=sum('costSubtotal'),tax=sum('costTax'),total=sum('costTotal');
 const saleAmounts=tmOCSaleTotals(lines,discount,saleTax),saleSubtotal=saleAmounts.subtotal,discountAmount=saleAmounts.discountAmount,taxable=saleAmounts.taxableAmount,saleTaxAmount=saleAmounts.tax,saleTotal=saleAmounts.total;
 if(before.paid&&(order.supplierId!==before.order.supplier_id||order.currency!==(before.order.currency||'USD')||!tmCorrectionSameMoney(subtotal,before.order.subtotal)||!tmCorrectionSameMoney(tax,before.order.tax_amount)||!tmCorrectionSameMoney(total,before.order.total)))throw tmCorrectionError('La OC ya fue pagada. No puede cambiar proveedor, moneda ni importes del costo hasta conciliar el pago.');
 const reset=sale.receive_status==='Recibido'&&!tmCorrectionSameMoney(saleTotal,sale.total);
 return {reason,order,lines,taxRate,saleTax,discount,subtotal,tax,total,saleSubtotal,discountAmount,taxable,saleTaxAmount,saleTotal,passengers:sum('quantity'),reset};
}
async function tmCorrectionReadOrder(client,id){
 const r=await client.query('SELECT * FROM purchase_orders WHERE id=$1 FOR UPDATE',[id]);
 if(!r.rows.length)throw tmCorrectionError('OC no encontrada.',404);
 return r.rows[0];
}
async function tmCorrectionLogistics(client,o,d,actor,linkedSale){
 if(!d.updatedAt||new Date(d.updatedAt).getTime()!==new Date(o.updated_at).getTime())throw tmCorrectionError('La OC cambió. Actualice la pantalla.');
 const time=String(d.time||'').trim();
 if(time&&!/^([01]\d|2[0-3]):[0-5]\d$/.test(time))throw tmCorrectionError('Hora inválida.',400);
 if([d.place,d.dropOff,d.notes].some(v=>String(v||'').length>4000))throw tmCorrectionError('Texto demasiado extenso.',400);
 const originalDate=tmCorrectionDate(o.service_date);
 const serviceDate=d.serviceDate===undefined?originalDate:d.serviceDate;
 if(typeof serviceDate!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(serviceDate)||!Number.isFinite(Date.parse(serviceDate))||new Date(serviceDate+'T00:00:00Z').toISOString().slice(0,10)!==serviceDate||serviceDate.slice(0,4)==='0000')throw tmCorrectionError('Fecha del servicio inválida.',400);
 const changed=serviceDate!==originalDate;
 let before=null,updatedSale=null;
 if(changed){
  if(!linkedSale)throw tmCorrectionError('Utilice Editar OC para cambiar la fecha de una orden sin factura.');
  if(d.dateChangeConfirmed!==true)throw tmCorrectionError('Confirme el cambio de fecha de la OC y la venta vinculada.',400);
  if(tmCorrectionDate(linkedSale.service_date)!==originalDate)throw tmCorrectionError('Las fechas originales de OC y factura no coinciden. Utilice la corrección coordinada autorizada.');
  before=await tmCorrectionSnapshot(client,o,linkedSale);
 }
 const updated=(await client.query("UPDATE purchase_orders SET service_time=$1,pickup_place=$2,drop_off=$3,notes=$4,updated_at=NOW(),updated_by_user_id=$5,service_date=$7 WHERE id=$6 RETURNING *",[time||null,d.place||null,d.dropOff||null,d.notes||null,actor,o.id,serviceDate])).rows[0];
 if(changed){
  updatedSale=(await client.query("UPDATE sales SET service_date=$1 WHERE id=$2 RETURNING *",[serviceDate,linkedSale.id])).rows[0];
  if(!updatedSale)throw tmCorrectionError('No se pudo actualizar la venta vinculada.');
  const after=await tmCorrectionSnapshot(client,updated,updatedSale);
  await client.query("INSERT INTO invoiced_order_corrections(order_id,sale_id,changed_by,reason,before_state,after_state) VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb)",[o.id,linkedSale.id,actor,'Reprogramación logística: '+originalDate+' → '+serviceDate,JSON.stringify(before),JSON.stringify(after)]);
 }
 return {order:updated,sale:updatedSale};
}
async function tmCorrectionPrepareAudit(){
 await pool.query("CREATE TABLE IF NOT EXISTS invoiced_order_corrections(id BIGSERIAL PRIMARY KEY,order_id UUID NOT NULL,sale_id UUID NOT NULL,changed_by UUID NOT NULL,changed_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),reason TEXT NOT NULL,before_state JSONB NOT NULL,after_state JSONB NOT NULL)");
 await pool.query("CREATE INDEX IF NOT EXISTS idx_invoiced_order_corrections_order ON invoiced_order_corrections(order_id,changed_at DESC)");
}
app.get('/api/purchase-orders/:id/correction',async(req,res)=>{
 if(!req.session.user)return res.status(401).json({error:'No autenticado.'});
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  if(!await tmCorrectionAccess(c,req.session.user.id,'purchase_orders.correct_invoiced'))throw tmCorrectionError('No tiene permiso para corregir OC facturadas.',403);
  const o=await tmCorrectionReadOrder(c,req.params.id),sale=await tmCorrectionFindSale(c,o);
  if(!sale)throw tmCorrectionError('La OC no está facturada.');
  const snap=await tmCorrectionSnapshot(c,o,sale);
  const history=(await c.query("SELECT a.id,a.changed_at,a.reason,a.before_state,a.after_state,COALESCE(u.name,'Usuario anterior') AS actor FROM invoiced_order_corrections a LEFT JOIN users u ON u.id=a.changed_by WHERE a.order_id=$1 ORDER BY a.changed_at DESC,a.id DESC",[o.id])).rows;
  await c.query('COMMIT');res.json({...snap,history});
 }catch(e){await c.query('ROLLBACK').catch(()=>{});res.status(e.httpStatus||500).json({error:e.httpStatus?e.message:'No fue posible consultar la corrección.'});}finally{c.release();}
});
app.put('/api/purchase-orders/:id/correction',async(req,res)=>{
 if(!req.session.user)return res.status(401).json({error:'No autenticado.'});
 const c=await pool.connect();
 try{
  await c.query('BEGIN');
  const actor=req.session.user.id;
  if(!await tmCorrectionAccess(c,actor,'purchase_orders.correct_invoiced'))throw tmCorrectionError('No tiene permiso para corregir OC facturadas.',403);
  const o=await tmCorrectionReadOrder(c,req.params.id);
  if((o.status||'active')!=='active')throw tmCorrectionError('La OC está cancelada.');
  const sale=await tmCorrectionFindSale(c,o);
  if(!sale)throw tmCorrectionError('La OC no está facturada.');
  const before=await tmCorrectionSnapshot(c,o,sale),d=req.body||{};
  if(!d.version||d.version!==before.version)throw tmCorrectionError('La OC, factura o estado de pago cambió. Abra nuevamente la corrección.');
  if(d.confirmed!==true)throw tmCorrectionError('Confirme la revisión de los documentos y GTI.',400);
  const v=tmCorrectionBuild(d,before),x=v.order;
  const names=(await c.query('SELECT id,name FROM tours WHERE id=ANY($1::uuid[])',[v.lines.map(l=>l.tourId)])).rows;
  const map=new Map(names.map(t=>[t.id,t.name]));
  if(v.lines.some(l=>!map.has(l.tourId)))throw tmCorrectionError('Uno de los tours no existe.',400);
  const first=v.lines[0];
  await c.query('UPDATE purchase_order_items SET active=FALSE,updated_at=NOW() WHERE purchase_order_id=$1 AND active=TRUE',[o.id]);
  await c.query('UPDATE sale_items SET active=FALSE,updated_at=NOW() WHERE sale_id=$1 AND active=TRUE',[sale.id]);
  for(const l of v.lines){
   const name=map.get(l.tourId);
   await c.query("INSERT INTO purchase_order_items(id,purchase_order_id,tour_id,description,quantity,unit_cost,subtotal,tax_rate,tax_amount,total,position,active) VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,TRUE)",[tmCorrectionCrypto.randomUUID(),o.id,l.tourId,name,l.quantity,l.unitCost,l.costSubtotal,v.taxRate,l.costTax,l.costTotal,l.position]);
   await c.query("INSERT INTO sale_items(id,sale_id,tour_id,description,quantity,unit_price,subtotal,position,active) VALUES($1,$2,$3,$4,$5,$6,$7,$8,TRUE)",[tmCorrectionCrypto.randomUUID(),sale.id,l.tourId,name,l.quantity,l.unitPrice,l.saleSubtotal,l.position]);
  }
  const updatedOrder=(await c.query("UPDATE purchase_orders SET client_id=$1,supplier_id=$2,seller_id=$3,tour_id=$4,client_name=$5,service_date=$6,service_time=$7,pickup_place=$8,drop_off=$9,passengers=$10,unit_cost=$11,subtotal=$12,tax_rate=$13,tax_amount=$14,total=$15,currency='USD',notes=$16,sale_id=$17,updated_by_user_id=$18,updated_at=NOW() WHERE id=$19 RETURNING *",[x.clientId,x.supplierId,x.sellerId,first.tourId,String(x.customerName).trim(),x.serviceDate,x.time||null,x.place||null,x.dropOff||null,v.passengers,first.unitCost,v.subtotal,v.taxRate,v.tax,v.total,x.notes||null,sale.id,actor,o.id])).rows[0];
  const updatedSale=(await c.query("UPDATE sales SET client_id=$1,seller_id=$2,tour_id=$3,client_name=$4,service_date=$5,passengers=$6,unit_price=$7,subtotal=$8,discount_amount=$9,taxable_amount=$10,tax_amount=$11,total=$12,discount_percent=$15,tax_rate=$16,currency='USD',receive_status=CASE WHEN $13 THEN 'Pendiente' ELSE receive_status END,received_by_user_id=CASE WHEN $13 THEN NULL ELSE received_by_user_id END,received_at=CASE WHEN $13 THEN NULL ELSE received_at END,receive_note=CASE WHEN $13 THEN NULL ELSE receive_note END WHERE id=$14 RETURNING *",[x.clientId,x.sellerId,first.tourId,String(x.customerName).trim(),x.serviceDate,v.passengers,first.unitPrice,v.saleSubtotal,v.discountAmount,v.taxable,v.saleTaxAmount,v.saleTotal,v.reset,sale.id,v.discount,v.saleTax])).rows[0];
  const quote={taxRate:v.saleTax,discount:v.discount,lines:v.lines.map(l=>({tourId:l.tourId,quantity:l.quantity,unitPrice:l.unitPrice}))};
  await tmOCSaveQuote(c,o.id,quote,actor);updatedOrder.customer_quote=quote;
  const after=await tmCorrectionSnapshot(c,updatedOrder,updatedSale);
  await c.query("INSERT INTO invoiced_order_corrections(order_id,sale_id,changed_by,reason,before_state,after_state) VALUES($1,$2,$3,$4,$5::jsonb,$6::jsonb)",[o.id,sale.id,actor,v.reason,JSON.stringify(before),JSON.stringify(after)]);
  await c.query('COMMIT');res.json({ok:true,orderNumber:o.number,saleNumber:sale.number,reset:v.reset});
 }catch(e){await c.query('ROLLBACK').catch(()=>{});console.error('Corrección coordinada:',e.message);res.status(e.httpStatus||500).json({error:e.httpStatus?e.message:'No se pudo corregir la OC y factura. No se guardaron cambios.'});}finally{c.release();}
});

app.put('/api/purchase-orders/:id', async (req, res) => {

  if (!req.session.user)
    return res.status(401).json({ error: 'No autenticado.' });

  if (!(await tmHasPermission(req, 'purchase_orders.edit')))
    return res.status(403).json({
      error: 'No tiene permiso para editar órdenes de compra.'
    });

  const d = req.body || {};

  if (!d.updatedAt)
    return res.status(400).json({
      error: 'No se recibió la versión de la OC. Recargue la información e intente nuevamente.'
    });

  const client = await pool.connect();

  try {

    await client.query('BEGIN');

    // ============================================================
    // BLOQUEO Y CONTROL DE CONCURRENCIA
    // ============================================================

    const current = await client.query(`
      SELECT *
      FROM purchase_orders
      WHERE id=$1
      FOR UPDATE
    `, [req.params.id]);

    if (!current.rows.length) {
      await client.query('ROLLBACK');

      return res.status(404).json({
        error: 'Orden de compra no encontrada.'
      });
    }

    const currentOrder = current.rows[0];

    if ((currentOrder.status || 'active') === 'cancelled') {
      await client.query('ROLLBACK');

      return res.status(409).json({
        error: 'Esta OC está cancelada. Debe reactivarla antes de editarla.'
      });
    }

    const currentUpdatedAt =
      new Date(currentOrder.updated_at).getTime();

    const receivedUpdatedAt =
      new Date(d.updatedAt).getTime();

    if (
      !Number.isFinite(currentUpdatedAt) ||
      !Number.isFinite(receivedUpdatedAt) ||
      currentUpdatedAt !== receivedUpdatedAt
    ) {
      await client.query('ROLLBACK');

      return res.status(409).json({
        error: 'Esta OC fue modificada por otro usuario. Recargue la información antes de guardarla.',
        conflict: true,
        order: currentOrder
      });
    }

    const linkedSale=await tmCorrectionFindSale(client,currentOrder);
    if(linkedSale&&d.logisticsOnly!==true){
      await client.query('ROLLBACK');
      return res.status(409).json({error:'OC facturada: utilice la corrección coordinada autorizada o edite únicamente logística.'});
    }
    if(d.logisticsOnly===true){
      const updated=await tmCorrectionLogistics(client,currentOrder,d,req.session.user.id,linkedSale);
      await client.query('COMMIT');return res.json(updated);
    }

    // ============================================================
    // NUEVO FLUJO: OC CON DETALLE DE SERVICIOS
    // ============================================================
    //
    // Solo se activa cuando el frontend envía items[].
    //
    // Las OCs históricas que no envían items conservan el flujo
    // legacy más abajo y NO son convertidas automáticamente.
    // ============================================================

    if(!Array.isArray(d.items)&&(await client.query('SELECT 1 FROM purchase_order_items WHERE purchase_order_id=$1 AND active=TRUE LIMIT 1',[currentOrder.id])).rows.length)throw tmCorrectionError('No se recibió el detalle de servicios. Actualice la pantalla.',409);
    if (Array.isArray(d.items)) {

      if (!d.items.length) {
        await client.query('ROLLBACK');

        return res.status(400).json({
          error: 'La orden debe contener al menos un servicio.'
        });
      }

      if (
        !d.clientId ||
        !d.supplierId ||
        !d.sellerId ||
        !String(d.customerName || '').trim() ||
        !d.serviceDate
      ) {
        await client.query('ROLLBACK');

        return res.status(400).json({
          error: 'Cliente, proveedor, vendedor, nombre del cliente y fecha del servicio son obligatorios.'
        });
      }

      // Bloquear las líneas actuales para una edición consistente.
      const existingResult = await client.query(`
        SELECT *
        FROM purchase_order_items
        WHERE purchase_order_id=$1
        FOR UPDATE
      `, [req.params.id]);

      const existingById = new Map(
        existingResult.rows.map(x => [x.id, x])
      );

      const processedItems = [];
      const receivedExistingIds = new Set();

      const taxRate = Number(d.taxRate ?? 13);

      if (![0,13].includes(taxRate)) {
        await client.query('ROLLBACK');

        return res.status(400).json({
          error: 'El porcentaje de IVA no es válido.'
        });
      }

      for (let index = 0; index < d.items.length; index++) {

        const rawItem = d.items[index] || {};

        if (!rawItem.tourId) {
          await client.query('ROLLBACK');

          return res.status(400).json({
            error: 'Cada línea debe tener un servicio o tour.'
          });
        }

        const quantity = Number(rawItem.quantity || 0);

        if (!Number.isFinite(quantity) || quantity <= 0) {
          await client.query('ROLLBACK');

          return res.status(400).json({
            error: 'La cantidad de cada servicio debe ser mayor que cero.'
          });
        }

        const tourResult = await client.query(`
          SELECT id,name,cost
          FROM tours
          WHERE id=$1
          LIMIT 1
        `, [rawItem.tourId]);

        if (!tourResult.rows.length) {
          await client.query('ROLLBACK');

          return res.status(400).json({
            error: 'Uno de los servicios seleccionados ya no existe.'
          });
        }

        const tour = tourResult.rows[0];

        // ====================================================
        // COSTO DE LA LINEA DEFINIDO POR LA OC
        // ====================================================
        //
        // La tarifa vigente se utiliza en el frontend para
        // proponer automáticamente el costo al seleccionar
        // TOUR + FECHA DE SERVICIO.
        //
        // Al guardar una edición, el valor recibido en
        // rawItem.unitCost es autoritativo. Esto permite que
        // un usuario autorizado ajuste manualmente el costo
        // sin que el backend vuelva a sustituirlo por la
        // tarifa estándar del tour.
        //
        // El costo realmente acordado queda persistido en
        // purchase_order_items.unit_cost y será el utilizado
        // por reportes, análisis y márgenes.
        // ====================================================

        const unitCost = Number(rawItem.unitCost);

        if (!Number.isFinite(unitCost) || unitCost < 0) {
          await client.query('ROLLBACK');

          return res.status(400).json({
            error: 'El costo de uno de los servicios no es válido.'
          });
        }

        const {subtotal,taxAmount,total}=tmOCCostLine(rawItem,taxRate);

        let itemId = null;

        // Si llega un ID existente debe pertenecer a esta misma OC.
        if (rawItem.id) {

          if (!existingById.has(rawItem.id)||receivedExistingIds.has(rawItem.id)) {
            await client.query('ROLLBACK');

            return res.status(400).json({
              error: 'Una de las líneas no pertenece a esta orden de compra.'
            });
          }

          itemId = rawItem.id;
          receivedExistingIds.add(itemId);

          await client.query(`
            UPDATE purchase_order_items
            SET
              tour_id=$1,
              description=$2,
              quantity=$3,
              unit_cost=$4,
              subtotal=$5,
              tax_rate=$6,
              tax_amount=$7,
              total=$8,
              position=$9,
              active=TRUE,
              updated_at=NOW()
            WHERE id=$10
              AND purchase_order_id=$11
          `, [
            rawItem.tourId,
            tour.name,
            quantity,
            unitCost,
            subtotal,
            taxRate,
            taxAmount,
            total,
            index,
            itemId,
            req.params.id
          ]);

        } else {

          itemId = require('crypto').randomUUID();

          await client.query(`
            INSERT INTO purchase_order_items(
              id,
              purchase_order_id,
              tour_id,
              description,
              quantity,
              unit_cost,
              subtotal,
              tax_rate,
              tax_amount,
              total,
              position,
              active
            )
            VALUES(
              $1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,TRUE
            )
          `, [
            itemId,
            req.params.id,
            rawItem.tourId,
            tour.name,
            quantity,
            unitCost,
            subtotal,
            taxRate,
            taxAmount,
            total,
            index
          ]);
        }

        processedItems.push({
          id: itemId,
          tourId: rawItem.tourId,
          description: tour.name,
          quantity,
          unitCost,
          subtotal,
          taxRate,
          taxAmount,
          total,
          position: index
        });
      }

      // ============================================================
      // SOFT DELETE
      // ============================================================
      // Una línea existente que ya no viene en la edición se conserva
      // físicamente, pero deja de formar parte de la OC activa.
      // ============================================================

      for (const existingItem of existingResult.rows) {

        if (
          existingItem.active !== false &&
          !receivedExistingIds.has(existingItem.id)
        ) {
          await client.query(`
            UPDATE purchase_order_items
            SET
              active=FALSE,
              updated_at=NOW()
            WHERE id=$1
              AND purchase_order_id=$2
          `, [
            existingItem.id,
            req.params.id
          ]);
        }
      }

      // ============================================================
      // CAMPOS LEGACY DEL ENCABEZADO
      // ============================================================
      // Se mantienen para compatibilidad con reportes y funciones
      // existentes mientras todo el sistema migra a detalle.
      // ============================================================

      const firstItem = processedItems[0];

      const passengers = processedItems.reduce(
        (sum, x) => sum + Number(x.quantity || 0),
        0
      );

      const subtotal = processedItems.reduce(
        (sum, x) => sum + Number(x.subtotal || 0),
        0
      );

      const taxAmount = processedItems.reduce(
        (sum, x) => sum + Number(x.taxAmount || 0),
        0
      );

      const total = processedItems.reduce(
        (sum, x) => sum + Number(x.total || 0),
        0
      );

      const r = await client.query(`
        UPDATE purchase_orders
        SET
          client_id=$1,
          supplier_id=$2,
          seller_id=$3,
          tour_id=$4,
          client_name=$5,
          issue_date=$6,
          service_date=$7,
          service_time=$8,
          pickup_place=$9,
          drop_off=$10,
          passengers=$11,
          unit_cost=$12,
          subtotal=$13,
          tax_rate=$14,
          tax_amount=$15,
          total=$16,
          currency=$17,
          notes=$18,
          updated_at=NOW(),
          updated_by_user_id=$20
        WHERE id=$19
        RETURNING *
      `, [
        d.clientId,
        d.supplierId,
        d.sellerId,
        firstItem.tourId,
        String(d.customerName || '').trim(),
        d.issueDate || null,
        d.serviceDate || null,
        d.time || null,
        d.place || null,
        d.dropOff || null,
        passengers,
        firstItem.unitCost,
        subtotal,
        taxRate,
        taxAmount,
        total,
        d.currency || 'USD',
        d.notes || null,
        req.params.id,
        req.session.user.id
      ]);

      const quote=tmOCQuote(d,d.items);
      tmOCMoneyCents(Math.round(subtotal*100));tmOCMoneyCents(Math.round(total*100));
      await tmOCProtectPaid(client,currentOrder,d,{taxRate,subtotal,taxAmount,total});
      await tmOCSaveQuote(client,req.params.id,quote,req.session.user.id);
      r.rows[0].customer_quote=quote;
      await client.query('COMMIT');

      return res.json({
        order: r.rows[0],
        items: processedItems
      });
    }

    // ============================================================
    // FLUJO LEGACY
    // ============================================================
    // Las OCs históricas siguen editándose exactamente como antes.
    // No se crean purchase_order_items automáticamente.
    // ============================================================

    const legacyCost=tmOCCostLine({quantity:d.pax,unitCost:d.unitCost},Number(d.taxRate??0));
    await tmOCProtectPaid(client,currentOrder,d,legacyCost);
    const r = await client.query(`
      UPDATE purchase_orders
      SET
        client_id=$1,
        supplier_id=$2,
        seller_id=$3,
        tour_id=$4,
        client_name=$5,
        issue_date=$6,
        service_date=$7,
        service_time=$8,
        pickup_place=$9,
        drop_off=$10,
        passengers=$11,
        unit_cost=$12,
        subtotal=$13,
        tax_rate=$14,
        tax_amount=$15,
        total=$16,
        currency=$17,
        notes=$18,
        updated_at=NOW(),
        updated_by_user_id=$20
      WHERE id=$19
      RETURNING *
    `, [
      d.clientId,
      d.supplierId,
      d.sellerId,
      d.tourId,
      String(d.customerName || '').trim(),
      d.issueDate || null,
      d.serviceDate || null,
      d.time || null,
      d.place || null,
      d.dropOff || null,
      Number(d.pax || 1),
      Number(d.unitCost || 0),
      legacyCost.subtotal,
      legacyCost.taxRate,
      legacyCost.taxAmount,
      legacyCost.total,
      d.currency || 'USD',
      d.notes || null,
      req.params.id,
      req.session.user.id
    ]);

    const quote=tmOCQuote(d,[{tourId:d.tourId,quantity:d.pax,unitSalePrice:d.unitSalePrice}]);
    await tmOCSaveQuote(client,req.params.id,quote,req.session.user.id);
    r.rows[0].customer_quote=quote;
    await client.query('COMMIT');

    res.json({
      order: r.rows[0]
    });

  } catch (e) {

    try {
      await client.query('ROLLBACK');
    } catch (_) {}

    console.error('Error actualizando OC:', e);

    res.status(e.httpStatus||500).json({
      error: e.httpStatus?e.message:'No fue posible actualizar la orden de compra.'
    });

  } finally {

    client.release();
  }
});


// ============================================================
// CANCELAR ORDEN DE COMPRA
// Conserva la OC para historial y auditoría.
// ============================================================

app.post('/api/purchase-orders/:id/cancel', async (req, res) => {

  if (!req.session.user)
    return res.status(401).json({ error: 'No autenticado.' });

  if (!(await tmHasPermission(req, 'purchase_orders.edit')))
    return res.status(403).json({
      error: 'No tiene permiso para cancelar órdenes de compra.'
    });

  const reason = String(req.body?.reason || '').trim();
  const notes = String(req.body?.notes || '').trim();

  if (!reason)
    return res.status(400).json({
      error: 'Debe indicar el motivo de cancelación.'
    });

  const client = await pool.connect();

  try {

    await client.query('BEGIN');

    const check = await client.query(`
      SELECT
        id,
        number,
        sale_id,
        COALESCE(status, 'active') AS status,
        updated_at,
        EXISTS(
          SELECT 1
          FROM payment_purchase_orders ppo
          WHERE ppo.purchase_order_id = purchase_orders.id
        ) AS has_payment
      FROM purchase_orders
      WHERE id=$1
      FOR UPDATE
    `, [req.params.id]);

    if (!check.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({
        error: 'Orden de compra no encontrada.'
      });
    }

    const o = check.rows[0];

    if (o.status === 'cancelled') {
      await client.query('ROLLBACK');
      return res.status(409).json({
        error: 'Esta OC ya se encuentra cancelada.'
      });
    }

    // Una OC con factura o pago asociado no debe cancelarse
    // sin un flujo específico de reversión.
    if (o.sale_id || o.has_payment) {
      await client.query('ROLLBACK');
      return res.status(409).json({
        error: 'Esta OC tiene una factura o pago asociado y no puede cancelarse desde Órdenes de Compra.'
      });
    }

    const r = await client.query(`
      UPDATE purchase_orders
      SET
        status='cancelled',
        cancellation_reason=$1,
        cancellation_notes=$2,
        cancelled_at=NOW(),
        cancelled_by_user_id=$3,
        updated_at=NOW(),
        updated_by_user_id=$3
      WHERE id=$4
      RETURNING *
    `, [
      reason,
      notes || null,
      req.session.user.id,
      req.params.id
    ]);

    await client.query('COMMIT');

    res.json({ order: r.rows[0] });

  } catch (e) {

    await client.query('ROLLBACK');

    console.error('Error cancelando OC:', e);

    res.status(500).json({
      error: 'No fue posible cancelar la orden de compra.'
    });

  } finally {
    client.release();
  }
});


// ============================================================
// REACTIVAR ORDEN DE COMPRA
// Mantiene la OC y devuelve su estado operativo a Activa.
// ============================================================

app.post('/api/purchase-orders/:id/reactivate', async (req, res) => {

  if (!req.session.user)
    return res.status(401).json({ error: 'No autenticado.' });

  if (!(await tmHasPermission(req, 'purchase_orders.edit')))
    return res.status(403).json({
      error: 'No tiene permiso para reactivar órdenes de compra.'
    });

  const client = await pool.connect();

  try {

    await client.query('BEGIN');

    const check = await client.query(`
      SELECT
        id,
        number,
        COALESCE(status, 'active') AS status
      FROM purchase_orders
      WHERE id=$1
      FOR UPDATE
    `, [req.params.id]);

    if (!check.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({
        error: 'Orden de compra no encontrada.'
      });
    }

    const o = check.rows[0];

    if (o.status !== 'cancelled') {
      await client.query('ROLLBACK');
      return res.status(409).json({
        error: 'Esta OC ya se encuentra activa.'
      });
    }

    const r = await client.query(`
      UPDATE purchase_orders
      SET
        status='active',
        updated_at=NOW(),
        updated_by_user_id=$1
      WHERE id=$2
      RETURNING *
    `, [
      req.session.user.id,
      req.params.id
    ]);

    await client.query('COMMIT');

    res.json({ order: r.rows[0] });

  } catch (e) {

    await client.query('ROLLBACK');

    console.error('Error reactivando OC:', e);

    res.status(500).json({
      error: 'No fue posible reactivar la orden de compra.'
    });

  } finally {
    client.release();
  }
});


app.delete('/api/purchase-orders/:id', async (req, res) => {
  if (!req.session.user)
    return res.status(401).json({ error: 'No autenticado.' });

  if (!(await tmHasPermission(req, 'purchase_orders.delete')))
    return res.status(403).json({ error: 'No tiene permiso para eliminar órdenes de compra.' });

  const client = await pool.connect();

  try {
    await client.query('BEGIN');

    const check = await client.query(`
      SELECT
        id,
        number,
        sale_id,
        EXISTS(
          SELECT 1
          FROM payment_purchase_orders ppo
          WHERE ppo.purchase_order_id = purchase_orders.id
        ) AS has_payment
      FROM purchase_orders
      WHERE id=$1
      FOR UPDATE
    `, [req.params.id]);

    if (!check.rows.length) {
      await client.query('ROLLBACK');
      return res.status(404).json({ error: 'Orden de compra no encontrada.' });
    }

    const o = check.rows[0];

    if (o.sale_id || o.has_payment) {
      await client.query('ROLLBACK');
      return res.status(409).json({
        error: 'No se puede eliminar una OC que ya tiene factura o pago asociado.'
      });
    }

    await client.query(
      'DELETE FROM purchase_orders WHERE id=$1',
      [req.params.id]
    );

    await client.query('COMMIT');

    res.json({ ok: true });

  } catch (e) {
    await client.query('ROLLBACK');
    console.error('Error eliminando OC:', e);

    res.status(500).json({
      error: 'No fue posible eliminar la orden de compra.'
    });

  } finally {
    client.release();
  }
});



// ============================================================
// OTRAS VENTAS - FACTURACION AUXILIAR DE RECEPCION
// Modulo completamente independiente de Tours / OCs / ventas.
// ============================================================

let otherSalesReady = Promise.resolve();

function tmMoneyRound(value) {
  return Math.round((Number(value || 0) + Number.EPSILON) * 100) / 100;
}

app.get('/api/other-sales', async (req, res) => {
  if (!req.session.user)
    return res.status(401).json({ error: 'No autenticado.' });

  if (!(await tmHasPermission(req, 'other_sales.view')))
    return res.status(403).json({ error: 'No tiene permiso para ver Otras ventas.' });

  try {
    await otherSalesReady;

    const from = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.from || ''))
      ? String(req.query.from)
      : null;
    const to = /^\d{4}-\d{2}-\d{2}$/.test(String(req.query.to || ''))
      ? String(req.query.to)
      : null;
    const receiveStatus =
      req.query.receiveStatus === 'Pendiente' || req.query.receiveStatus === 'Recibido'
        ? req.query.receiveStatus
        : null;

    const values = [];
    const where = [];

    if (from) {
      values.push(from);
      where.push(`os.sale_date >= $${values.length}::date`);
    }

    if (to) {
      values.push(to);
      where.push(`os.sale_date < ($${values.length}::date + INTERVAL '1 day')`);
    }

    if (receiveStatus) {
      values.push(receiveStatus);
      where.push(`os.receive_status = $${values.length}`);
    }

    const r = await pool.query(`
      SELECT
        os.id,
        os.number,
        os.sale_date,
        os.tax_applied,
        os.tax_rate,
        os.subtotal,
        os.tax_amount,
        os.total,
        os.payment_method,
        os.currency,
        os.status,
        os.receive_status,
        os.received_at,
        os.receive_note,
        os.cancelled_at,
        os.cancellation_reason,
        cu.name AS created_by_name,
        ru.name AS received_by_name,
        xu.name AS cancelled_by_name
      FROM other_sales os
      LEFT JOIN users cu ON cu.id=os.created_by_user_id
      LEFT JOIN users ru ON ru.id=os.received_by_user_id
      LEFT JOIN users xu ON xu.id=os.cancelled_by_user_id
      ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
      ORDER BY
        CAST(SUBSTRING(os.number FROM 4) AS INTEGER) DESC
    `, values);

    if (!r.rows.length) {
      return res.json({ sales: [] });
    }

    const ids = r.rows.map(x => x.id);
    const itemRows = await pool.query(`
      SELECT
        id,
        other_sale_id,
        description,
        quantity,
        unit_price,
        subtotal,
        position
      FROM other_sale_items
      WHERE other_sale_id::text = ANY($1::text[])
      ORDER BY other_sale_id, position, created_at
    `, [ids]);

    const bySale = {};
    for (const item of itemRows.rows) {
      if (!bySale[item.other_sale_id]) bySale[item.other_sale_id] = [];
      bySale[item.other_sale_id].push({
        id: item.id,
        description: item.description,
        quantity: Number(item.quantity || 0),
        unitPrice: Number(item.unit_price || 0),
        subtotal: Number(item.subtotal || 0),
        position: Number(item.position || 0)
      });
    }

    res.json({
      sales: r.rows.map(x => ({
        id: x.id,
        number: x.number,
        saleDate: x.sale_date,
        taxApplied: !!x.tax_applied,
        taxRate: Number(x.tax_rate || 0),
        subtotal: Number(x.subtotal || 0),
        tax: Number(x.tax_amount || 0),
        total: Number(x.total || 0),
        paymentMethod: x.payment_method,
        currency: x.currency || 'USD',
        status: x.status,
        receiveStatus: x.receive_status,
        receivedAt: x.received_at,
        receiveNote: x.receive_note || '',
        cancelledAt: x.cancelled_at,
        cancellationReason: x.cancellation_reason || '',
        createdBy: x.created_by_name || '',
        receivedBy: x.received_by_name || '',
        cancelledBy: x.cancelled_by_name || '',
        items: bySale[x.id] || []
      }))
    });
  } catch (e) {
    console.error('Error leyendo Otras ventas:', e);
    res.status(500).json({ error: 'No fue posible cargar Otras ventas.' });
  }
});

app.post('/api/other-sales', async (req, res) => {
  if (!req.session.user)
    return res.status(401).json({ error: 'No autenticado.' });

  if (!(await tmHasPermission(req, 'other_sales.create')))
    return res.status(403).json({ error: 'No tiene permiso para crear Otras ventas.' });

  const d = req.body || {};
  const items = Array.isArray(d.items) ? d.items : [];
  const paymentMethod = String(d.paymentMethod || '').trim();
  const currency = String(d.currency || 'USD').trim().toUpperCase();
  const taxApplied = !!d.taxApplied;

  if (!['USD', 'CRC'].includes(currency))
    return res.status(400).json({ error: 'Seleccione dólares o colones.' });

  if (!['Efectivo', 'Tarjeta'].includes(paymentMethod))
    return res.status(400).json({ error: 'Seleccione Efectivo o Tarjeta.' });

  if (!items.length || items.length > 100)
    return res.status(400).json({ error: 'Debe agregar al menos un artículo.' });

  const cleanItems = [];

  for (let i = 0; i < items.length; i++) {
    const description = String(items[i]?.description || '').trim();
    const quantity = Number(items[i]?.quantity || 0);
    const unitPrice = Number(items[i]?.unitPrice || 0);

    if (!description || description.length > 250)
      return res.status(400).json({ error: 'Cada artículo debe tener una descripción válida.' });

    if (!Number.isFinite(quantity) || quantity <= 0 || quantity > 100000)
      return res.status(400).json({ error: 'La cantidad de cada artículo debe ser mayor que cero.' });

    if (!Number.isFinite(unitPrice) || unitPrice < 0 || unitPrice > 100000000)
      return res.status(400).json({ error: 'Revise el precio unitario de los artículos.' });

    const lineSubtotal = tmMoneyRound(quantity * unitPrice);

    cleanItems.push({
      id: require('crypto').randomUUID(),
      description,
      quantity,
      unitPrice: tmMoneyRound(unitPrice),
      subtotal: lineSubtotal,
      position: i
    });
  }

  const subtotal = tmMoneyRound(
    cleanItems.reduce((sum, item) => sum + item.subtotal, 0)
  );
  const taxRate = taxApplied ? 13 : 0;
  const tax = taxApplied ? tmMoneyRound(subtotal * 0.13) : 0;
  const total = tmMoneyRound(subtotal + tax);

  const client = await pool.connect();

  try {
    await otherSalesReady;
    await client.query('BEGIN');

    await client.query(
      "INSERT INTO sequences(code,current_value) VALUES('OV',0) ON CONFLICT(code) DO NOTHING"
    );

    const seq = await client.query(
      "UPDATE sequences SET current_value=current_value+1 WHERE code='OV' RETURNING current_value"
    );

    const number = 'OV-' + String(seq.rows[0].current_value);
    const id = require('crypto').randomUUID();

    await client.query(`
      INSERT INTO other_sales(
        id,
        number,
        sale_date,
        tax_applied,
        tax_rate,
        subtotal,
        tax_amount,
        total,
        payment_method,
        currency,
        status,
        receive_status,
        created_by_user_id
      )
      VALUES(
        $1,$2,NOW(),$3,$4,$5,$6,$7,$8,$9,
        'active','Pendiente',$10
      )
    `, [
      id,
      number,
      taxApplied,
      taxRate,
      subtotal,
      tax,
      total,
      paymentMethod,
      currency,
      req.session.user.id
    ]);

    for (const item of cleanItems) {
      await client.query(`
        INSERT INTO other_sale_items(
          id,
          other_sale_id,
          description,
          quantity,
          unit_price,
          subtotal,
          position
        )
        VALUES($1,$2,$3,$4,$5,$6,$7)
      `, [
        item.id,
        id,
        item.description,
        item.quantity,
        item.unitPrice,
        item.subtotal,
        item.position
      ]);
    }

    await client.query('COMMIT');

    res.status(201).json({
      sale: {
        id,
        number,
        saleDate: new Date().toISOString(),
        taxApplied,
        taxRate,
        subtotal,
        tax,
        total,
        paymentMethod,
        currency,
        status: 'active',
        receiveStatus: 'Pendiente',
        createdBy: req.session.user.name || '',
        items: cleanItems
      }
    });

  } catch (e) {
    await client.query('ROLLBACK').catch(() => {});
    console.error('Error creando Otra venta:', e);
    res.status(500).json({ error: 'No fue posible crear la venta.' });
  } finally {
    client.release();
  }
});

app.patch('/api/other-sales/:id/receive', async (req, res) => {
  if (!req.session.user)
    return res.status(401).json({ error: 'No autenticado.' });

  if (!(await tmHasPermission(req, 'other_sales.receive')))
    return res.status(403).json({
      error: 'No tiene permiso para confirmar dinero recibido.'
    });

  const note = String(req.body?.note || '').trim();

  if (note.length > 1000)
    return res.status(400).json({ error: 'La observación es demasiado extensa.' });

  try {
    await otherSalesReady;

    const r = await pool.query(`
      UPDATE other_sales
      SET
        receive_status='Recibido',
        received_by_user_id=$1,
        received_at=NOW(),
        receive_note=$2,
        updated_at=NOW()
      WHERE id=$3
        AND status='active'
        AND receive_status='Pendiente'
      RETURNING id,number,total,payment_method,receive_status,received_at
    `, [
      req.session.user.id,
      note || null,
      req.params.id
    ]);

    if (!r.rows.length)
      return res.status(409).json({
        error: 'La venta ya fue recibida, está anulada o cambió de estado.'
      });

    res.json({
      ok: true,
      sale: r.rows[0]
    });

  } catch (e) {
    console.error('Error confirmando Otra venta:', e);
    res.status(500).json({ error: 'No fue posible confirmar el dinero recibido.' });
  }
});

app.post('/api/other-sales/:id/cancel', async (req, res) => {
  if (!req.session.user)
    return res.status(401).json({ error: 'No autenticado.' });

  if (!(await tmHasPermission(req, 'other_sales.cancel')))
    return res.status(403).json({ error: 'No tiene permiso para anular Otras ventas.' });

  const reason = String(req.body?.reason || '').trim();

  if (!reason || reason.length > 1000)
    return res.status(400).json({ error: 'Indique el motivo de la anulación.' });

  try {
    await otherSalesReady;

    const r = await pool.query(`
      UPDATE other_sales
      SET
        status='cancelled',
        cancelled_by_user_id=$1,
        cancelled_at=NOW(),
        cancellation_reason=$2,
        updated_at=NOW()
      WHERE id=$3
        AND status='active'
        AND receive_status='Pendiente'
      RETURNING id,number
    `, [
      req.session.user.id,
      reason,
      req.params.id
    ]);

    if (!r.rows.length)
      return res.status(409).json({
        error: 'Solo se pueden anular ventas activas que todavía estén Pendientes.'
      });

    res.json({ ok: true, sale: r.rows[0] });

  } catch (e) {
    console.error('Error anulando Otra venta:', e);
    res.status(500).json({ error: 'No fue posible anular la venta.' });
  }
});


const port = process.env.PORT || 3000;
const databaseUrl = process.env.DATABASE_URL;
if (!databaseUrl) {
  console.error('DATABASE_URL no está configurada. En Railway se inyecta automáticamente al conectar el servicio Postgres.');
  process.exit(1);
}

const pool = new Pool({ connectionString: databaseUrl, ssl: process.env.NODE_ENV === 'production' ? { rejectUnauthorized: false } : false });
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.static(path.join(__dirname, 'public')));

const q = (text, params=[]) => pool.query(text, params);

// Estructura independiente para Otras ventas.
otherSalesReady = (async () => {
  try {
    await pool.query(`
      CREATE TABLE IF NOT EXISTS other_sales (
        id UUID PRIMARY KEY,
        number TEXT NOT NULL UNIQUE,
        sale_date TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        tax_applied BOOLEAN NOT NULL DEFAULT FALSE,
        tax_rate NUMERIC(7,4) NOT NULL DEFAULT 0,
        subtotal NUMERIC(14,2) NOT NULL DEFAULT 0,
        tax_amount NUMERIC(14,2) NOT NULL DEFAULT 0,
        total NUMERIC(14,2) NOT NULL DEFAULT 0,
        payment_method TEXT NOT NULL,
        status TEXT NOT NULL DEFAULT 'active',
        receive_status TEXT NOT NULL DEFAULT 'Pendiente',
        created_by_user_id UUID REFERENCES users(id),
        received_by_user_id UUID REFERENCES users(id),
        received_at TIMESTAMPTZ,
        receive_note TEXT,
        cancelled_by_user_id UUID REFERENCES users(id),
        cancelled_at TIMESTAMPTZ,
        cancellation_reason TEXT,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        CONSTRAINT other_sales_payment_method
          CHECK (payment_method IN ('Efectivo','Tarjeta')),
        CONSTRAINT other_sales_status
          CHECK (status IN ('active','cancelled')),
        CONSTRAINT other_sales_receive_status
          CHECK (receive_status IN ('Pendiente','Recibido'))
      )
    `);

    await pool.query(`
      ALTER TABLE other_sales
      ADD COLUMN IF NOT EXISTS currency TEXT NOT NULL DEFAULT 'USD'
    `);

    await pool.query(`
      CREATE TABLE IF NOT EXISTS other_sale_items (
        id UUID PRIMARY KEY,
        other_sale_id UUID NOT NULL
          REFERENCES other_sales(id) ON DELETE CASCADE,
        description TEXT NOT NULL,
        quantity NUMERIC(12,2) NOT NULL DEFAULT 1,
        unit_price NUMERIC(14,2) NOT NULL DEFAULT 0,
        subtotal NUMERIC(14,2) NOT NULL DEFAULT 0,
        position INTEGER NOT NULL DEFAULT 0,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_other_sales_date
      ON other_sales(sale_date)
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_other_sales_receive
      ON other_sales(receive_status,status)
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_other_sale_items_sale
      ON other_sale_items(other_sale_id)
    `);

    console.log('OK: módulo Otras ventas disponible.');
  } catch (e) {
    console.error('ERROR preparando Otras ventas:', e.message);
    throw e;
  }
})();


// La tabla de pagos histórica permanece intacta; la marca es aditiva.
const accountsPayableReady = pool.query(`
  ALTER TABLE payments ADD COLUMN IF NOT EXISTS is_prepayment BOOLEAN NOT NULL DEFAULT FALSE
`);

app.post('/api/payments', async (req, res) => {
  if (!req.session.user) return res.status(401).json({error:'No autenticado.'});
  if (!(await tmHasPermission(req, 'payments.create')))
    return res.status(403).json({error:'No tiene permiso para registrar pagos.'});
  const {orderIds, date, receipt, notes, prepayment} = req.body || {};
  const ids = Array.isArray(orderIds) ? [...new Set(orderIds)] : [];
  if (!ids.length || ids.length > 200 || ids.some(id => typeof id !== 'string') ||
      !/^\d{4}-\d{2}-\d{2}$/.test(date || '') ||
      !Number.isFinite(Date.parse(date)) || !String(receipt || '').trim() ||
      String(receipt).length > 250 || String(notes || '').length > 2000)
    return res.status(400).json({error:'Revise las OC, fecha y comprobante del pago.'});
  const client = await pool.connect();
  try {
    await accountsPayableReady;
    await client.query('BEGIN');
    const found = await client.query(`
      SELECT id, supplier_id, total, currency, service_date::date::text AS service_date, payment_status,
             COALESCE(status,'active') AS status
      FROM purchase_orders WHERE id::text = ANY($1::text[]) ORDER BY id FOR UPDATE
    `,[ids]);
    const rows = found.rows;
    const linked = await client.query(`SELECT purchase_order_id FROM payment_purchase_orders
      WHERE purchase_order_id::text = ANY($1::text[])`,[ids]);
    if (rows.length !== ids.length || linked.rows.length ||
        rows.some(o => o.status !== 'active' || o.payment_status === 'Pagado') ||
        new Set(rows.map(o => o.supplier_id)).size !== 1 ||
        new Set(rows.map(o => o.currency || 'USD')).size !== 1) {
      await client.query('ROLLBACK');
      return res.status(409).json({error:'Las OC cambiaron, están canceladas, pagadas o pertenecen a distintos proveedores o monedas. Actualice la pantalla.'});
    }
    const today = new Intl.DateTimeFormat('en-CA',{timeZone:'America/Costa_Rica',year:'numeric',month:'2-digit',day:'2-digit'}).format(new Date());
    if (!prepayment && rows.some(o => String(o.service_date).slice(0,10) > today)) {
      await client.query('ROLLBACK');
      return res.status(400).json({error:'Los servicios futuros requieren marcar el pago como prepago.'});
    }
    // Bloqueo transaccional del consecutivo, compatible con los pagos anteriores.
    await client.query("INSERT INTO sequences(code,current_value) VALUES('P',0) ON CONFLICT(code) DO NOTHING");
    const seq = await client.query("UPDATE sequences SET current_value=current_value+1 WHERE code='P' RETURNING current_value");
    const number = 'P-' + String(seq.rows[0].current_value).padStart(6,'0');
    const total = rows.reduce((sum,o) => sum + Math.round(Number(o.total)*100),0)/100;
    if (!Number.isFinite(total) || total < 0) throw new Error('Total inválido');
    const id = require('crypto').randomUUID();
    await client.query(`INSERT INTO payments(id,number,supplier_id,payment_date,receipt_number,total,notes,is_prepayment)
      VALUES($1,$2,$3,$4,$5,$6,$7,$8)`,
      [id,number,rows[0].supplier_id,date,String(receipt).trim(),total,String(notes||'').trim()||null,!!prepayment]);
    for (const o of rows) {
      await client.query(`INSERT INTO payment_purchase_orders(payment_id,purchase_order_id,amount)
        VALUES($1,$2,$3)`,[id,o.id,o.total]);
    }
    await client.query(`UPDATE purchase_orders SET payment_status='Pagado',payment_date=$1,payment_receipt=$2
      WHERE id::text = ANY($3::text[])`,[date,String(receipt).trim(),ids]);
    await client.query('COMMIT');
    res.status(201).json({id,number,total});
  } catch (e) {
    await client.query('ROLLBACK').catch(()=>{});
    console.error('Error registrando pago:',e);
    res.status(500).json({error:'No fue posible registrar el pago.'});
  } finally { client.release(); }
});


// ============================================================
// ESTADO Y CANCELACION DE OCs
// Migración aditiva: no elimina ni modifica OCs existentes.
// Las OCs históricas con status NULL se interpretan como activas.
// ============================================================

(async () => {
  try {

    await pool.query(`
      ALTER TABLE purchase_orders
      ADD COLUMN IF NOT EXISTS status TEXT
    `);

    await pool.query(`
      ALTER TABLE purchase_orders
      ADD COLUMN IF NOT EXISTS cancellation_reason TEXT
    `);

    await pool.query(`
      ALTER TABLE purchase_orders
      ADD COLUMN IF NOT EXISTS cancellation_notes TEXT
    `);

    await pool.query(`
      ALTER TABLE purchase_orders
      ADD COLUMN IF NOT EXISTS cancelled_at TIMESTAMPTZ
    `);

    await pool.query(`
      ALTER TABLE purchase_orders
      ADD COLUMN IF NOT EXISTS cancelled_by_user_id UUID
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_purchase_orders_status
      ON purchase_orders(status)
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_purchase_orders_cancelled_by
      ON purchase_orders(cancelled_by_user_id)
    `);

    console.log('OK: estado y cancelación de OCs disponible.');

  } catch (e) {

    console.error(
      'ERROR creando estado y cancelación de OCs:',
      e.message
    );

  }
})();





// ============================================================
// DETALLE DE SERVICIOS DE FACTURAS
// Migración aditiva.
// No modifica ni convierte facturas históricas.
// ============================================================

const saleItemsReady = (async () => {
  try {

    await pool.query(`
      CREATE TABLE IF NOT EXISTS sale_items (
        id UUID PRIMARY KEY,
        sale_id UUID NOT NULL
          REFERENCES sales(id) ON DELETE CASCADE,
        tour_id UUID
          REFERENCES tours(id),
        description TEXT NOT NULL,
        quantity NUMERIC(12,2) NOT NULL DEFAULT 1,
        unit_price NUMERIC(14,2) NOT NULL DEFAULT 0,
        subtotal NUMERIC(14,2) NOT NULL DEFAULT 0,
        position INTEGER NOT NULL DEFAULT 0,
        active BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_sale_items_sale
      ON sale_items(sale_id)
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_sale_items_tour
      ON sale_items(tour_id)
    `);

    console.log('OK: detalle de servicios de facturas disponible.');

  } catch (e) {

    console.error(
      'ERROR creando detalle de servicios de facturas:',
      e.message
    );

    throw e;
  }
})();


// ============================================================
// DETALLE DE SERVICIOS DE ORDENES DE COMPRA
// Migración aditiva.
// No modifica ni convierte OCs históricas.
// ============================================================

const purchaseOrderItemsReady = (async () => {
  try {

    await pool.query(`
      CREATE TABLE IF NOT EXISTS purchase_order_items (
        id UUID PRIMARY KEY,
        purchase_order_id UUID NOT NULL
          REFERENCES purchase_orders(id) ON DELETE CASCADE,
        tour_id UUID
          REFERENCES tours(id),
        description TEXT NOT NULL,
        quantity NUMERIC(12,2) NOT NULL DEFAULT 1,
        unit_cost NUMERIC(14,2) NOT NULL DEFAULT 0,
        subtotal NUMERIC(14,2) NOT NULL DEFAULT 0,
        tax_rate NUMERIC(7,4) NOT NULL DEFAULT 0,
        tax_amount NUMERIC(14,2) NOT NULL DEFAULT 0,
        total NUMERIC(14,2) NOT NULL DEFAULT 0,
        position INTEGER NOT NULL DEFAULT 0,
        active BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
      )
    `);

    await pool.query(`
      ALTER TABLE purchase_order_items
      ADD COLUMN IF NOT EXISTS position INTEGER NOT NULL DEFAULT 0
    `);

    await pool.query(`
      ALTER TABLE purchase_order_items
      ADD COLUMN IF NOT EXISTS active BOOLEAN NOT NULL DEFAULT TRUE
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_purchase_order_items_order
      ON purchase_order_items(purchase_order_id)
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_purchase_order_items_tour
      ON purchase_order_items(tour_id)
    `);

    console.log('OK: detalle de servicios de OCs disponible.');

  } catch (e) {
    console.error(
      'ERROR creando detalle de servicios de OCs:',
      e.message
    );

    throw e;
  }
})();


// ============================================================
// TARIFAS POR VIGENCIA DE TOURS
// ============================================================
// Esta migración es aditiva.
// No elimina ni modifica OCs, ventas ni tours existentes.
//
// Cada tarifa pertenece a un TOUR y tiene:
// - fecha inicial
// - fecha final
// - costo
// - precio de venta
// - estado activo
//
// Las OCs existentes conservan sus propios valores.
// ============================================================

const tmTourRatesReady=(async () => {
  try {

    await pool.query(`
      CREATE TABLE IF NOT EXISTS tour_rates (
        id UUID PRIMARY KEY,
        tour_id UUID NOT NULL REFERENCES tours(id) ON DELETE CASCADE,
        valid_from DATE NOT NULL,
        valid_to DATE NOT NULL,
        cost NUMERIC(14,2) NOT NULL DEFAULT 0,
        sale_price NUMERIC(14,2) NOT NULL DEFAULT 0,
        active BOOLEAN NOT NULL DEFAULT TRUE,
        created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
        updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),

        CONSTRAINT tour_rates_valid_dates
          CHECK (valid_to >= valid_from),

        CONSTRAINT tour_rates_cost_nonnegative
          CHECK (cost >= 0),

        CONSTRAINT tour_rates_sale_nonnegative
          CHECK (sale_price >= 0)
      )
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_tour_rates_tour
      ON tour_rates(tour_id)
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_tour_rates_dates
      ON tour_rates(tour_id, valid_from, valid_to)
    `);

    console.log('OK: estructura de tarifas por vigencia disponible.');

  } catch (e) {
    console.error(
      'ERROR creando tarifas por vigencia:',
      e.message
    );
    throw e;
  }
})();


// ============================================================
// AUDITORIA DE OCs
// Registra automáticamente quién realizó la última modificación.
// La migración es aditiva y no elimina ni modifica información existente.
// ============================================================
(async () => {
  try {
    await pool.query(`
      ALTER TABLE purchase_orders
      ADD COLUMN IF NOT EXISTS updated_by_user_id UUID
    `);

    await pool.query(`
      CREATE INDEX IF NOT EXISTS idx_purchase_orders_updated_by_user
      ON purchase_orders(updated_by_user_id)
    `);

    console.log('OK: auditoría de OCs disponible.');
  } catch (e) {
    console.error('ERROR creando auditoría de OCs:', e.message);
  }
})();



// ============================================================
// CARGA INICIAL DE TARIFAS DE TOURS
// ============================================================
// Crea una tarifa base para los Tours que todavía no tengan
// ninguna tarifa configurada.
//
// La tarifa base conserva los valores actuales:
//   tours.cost        -> costo
//   tours.hotel_price -> precio de venta
//
// La vigencia inicial llega hasta 31/12/2026.
// Las tarifas de 2027 y futuras se configurarán posteriormente.
//
// IMPORTANTE:
// - No modifica tours.
// - No modifica OCs.
// - No modifica ventas.
// - No modifica pagos.
// - No elimina registros.
// - No duplica tarifas si ya existen.
// ============================================================

// Carga y ajuste históricos ya aplicados. No repetir en cada despliegue.
// Las nuevas altas crean explícitamente sus tarifas; los tours sin tarifa quedan visibles para revisión.

// ============================================================
// API — TARIFAS POR VIGENCIA
// ============================================================

app.get('/api/tour-rates/:tourId', async (req,res) => {
  if (!req.session.user)
    return res.status(401).json({error:'No autenticado.'});

  try {
    const r = await pool.query(`
      SELECT
        id,
        tour_id,
        valid_from,
        valid_to,
        cost,
        sale_price,
        active,
        created_at,
        updated_at
      FROM tour_rates
      WHERE tour_id=$1
      ORDER BY valid_from ASC, valid_to ASC
    `,[req.params.tourId]);

    res.json({
      rates:r.rows.map(x=>({
        id:x.id,
        tourId:x.tour_id,
        validFrom:x.valid_from,
        validTo:x.valid_to,
        cost:Number(x.cost||0),
        salePrice:Number(x.sale_price||0),
        active:x.active,
        createdAt:x.created_at,
        updatedAt:x.updated_at
      }))
    });

  } catch(e) {
    console.error('Error consultando tarifas:',e);
    res.status(500).json({
      error:'No fue posible consultar las tarifas.'
    });
  }
});



const tmRateCrypto=require('crypto');
const TM_RATE_IMPORT_PERMISSION='tours.import_excel';
function tmRateError(message,httpStatus=400){const e=new Error(message);e.httpStatus=httpStatus;return e;}
function tmRateName(v){return String(v||'').normalize('NFKC').trim().replace(/\s+/g,' ').toLocaleLowerCase('es');}
function tmRateDate(v){return v instanceof Date?v.toISOString().slice(0,10):String(v||'').slice(0,10);}
function tmRateValidDate(v){return typeof v==='string'&&/^\d{4}-\d{2}-\d{2}$/.test(v)&&v>='1900-01-01'&&v<='9999-12-31'&&Number.isFinite(Date.parse(v))&&new Date(v+'T00:00:00Z').toISOString().slice(0,10)===v;}
function tmRatePrice(v){if(v===null||v===undefined||v===''||typeof v==='boolean'||!['number','string'].includes(typeof v))throw tmRateError('Importe obligatorio.');if(typeof v==='string'&&!/^\d+(\.\d{1,2})?$/.test(v.trim()))throw tmRateError('Importe inválido: use números USD con hasta dos decimales.');const n=Number(v);if(!Number.isFinite(n)||n<0||n>9999999999||Math.abs(n*100-Math.round(n*100))>1e-5)throw tmRateError('Importe inválido: use números USD con hasta dos decimales.');return Math.round(n*100)/100;}
function tmRateToday(){const p=new Intl.DateTimeFormat('en-US',{timeZone:'America/Costa_Rica',year:'numeric',month:'2-digit',day:'2-digit'}).formatToParts(new Date());return ['year','month','day'].map(k=>p.find(x=>x.type===k).value).join('-');}
function tmRateRange(a,b){return a.validFrom<=b.validTo&&a.validTo>=b.validFrom;}
async function tmRatePrepareImport(){
 await pool.query("CREATE TABLE IF NOT EXISTS tour_document_names(kind TEXT NOT NULL,document_id UUID NOT NULL,tour_id UUID NOT NULL,name TEXT NOT NULL,PRIMARY KEY(kind,document_id,tour_id))");
 await pool.query("CREATE TABLE IF NOT EXISTS tour_import_owner(singleton BOOLEAN PRIMARY KEY DEFAULT TRUE CHECK(singleton),user_id UUID NOT NULL)");
 await pool.query("CREATE TABLE IF NOT EXISTS tour_import_audit(id BIGSERIAL PRIMARY KEY,actor_id UUID NOT NULL,file_name TEXT NOT NULL,created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),summary JSONB NOT NULL,changes JSONB NOT NULL)");
 const old=await pool.query("SELECT user_id FROM tour_import_owner WHERE singleton=TRUE");
 if(!old.rows.length){
  const r=await pool.query("SELECT id,name FROM users WHERE active=TRUE AND role='admin'");
  const matching=r.rows.filter(x=>String(x.name||'').normalize('NFD').replace(/[\u0300-\u036f]/g,'').trim().toLowerCase()==='fabian');
  if(matching.length===1){await pool.query("INSERT INTO tour_import_owner(singleton,user_id) VALUES(TRUE,$1) ON CONFLICT(singleton) DO NOTHING",[matching[0].id]);console.log('Importación de tarifas: propietario exclusivo configurado.');}
  else console.warn('Importación de tarifas deshabilitada: no se identificó una única cuenta administradora Fabian.');
 }
}
async function tmRateIsOwner(client,id){
 if(!id)return false;
 const r=await client.query("SELECT 1 FROM tour_import_owner o JOIN users u ON u.id=o.user_id WHERE o.singleton=TRUE AND o.user_id=$1 AND u.active=TRUE AND u.role='admin'",[id]);
 return r.rows.length===1;
}
async function tmRateRequireOwner(c,req){if(!await tmRateIsOwner(c,req.session.user?.id))throw tmRateError('La carga masiva está reservada al propietario autorizado.',403);}
async function tmRateTxn(req,res,work,owner=false){
 if(!req.session.user)return res.status(401).json({error:'No autenticado.'});
 let c;try{c=await pool.connect();await c.query('BEGIN');
 if(owner)await tmRateRequireOwner(c,req);
 await c.query('LOCK TABLE tours, tour_rates IN SHARE ROW EXCLUSIVE MODE');
 const data=await work(c);await c.query('COMMIT');res.json(data);
 }catch(e){if(c)await c.query('ROLLBACK').catch(()=>{});if(!e.httpStatus)console.error('Tours y tarifas:',e.message);res.status(e.httpStatus||500).json({error:e.httpStatus?e.message:'No se pudo completar la operación. No se guardaron cambios.'});}finally{if(c)c.release();}
}
async function tmRateCatalog(c){
 const t=(await c.query("SELECT id,name,currency,hotel_price,cost,active FROM tours ORDER BY id")).rows.map(x=>({...x,hotel_price:Number(x.hotel_price||0),cost:Number(x.cost||0)}));
 const r=(await c.query("SELECT id,tour_id,valid_from,valid_to,cost,sale_price,active FROM tour_rates ORDER BY tour_id,valid_from,valid_to,id")).rows.map(x=>({id:x.id,tourId:x.tour_id,validFrom:tmRateDate(x.valid_from),validTo:tmRateDate(x.valid_to),cost:Number(x.cost),salePrice:Number(x.sale_price),active:x.active}));
 return {tours:t,rates:r};
}
function tmRateSimilar(a,b){
 const clean=x=>tmRateName(x).normalize('NFD').replace(/[\u0300-\u036f]/g,'').replace(/[^a-z0-9]/g,'');
 a=clean(a);b=clean(b);if(!a||!b)return false;if(a===b)return true;
 if(Math.min(a.length,b.length)<5||Math.abs(a.length-b.length)>2)return false;
 let prev=Array.from({length:b.length+1},(_,i)=>i);
 for(let i=1;i<=a.length;i++){const next=[i];for(let j=1;j<=b.length;j++)next[j]=Math.min(prev[j]+1,next[j-1]+1,prev[j-1]+(a[i-1]===b[j-1]?0:1));if(Math.min(...next)>2)return false;prev=next;}
 return prev[b.length]<=Math.min(2,Math.floor(Math.max(a.length,b.length)*.12));
}

// Preserve the label currently available for legacy documents without a stored description.
async function tmRateRename(c,id,name){
 const old=(await c.query("SELECT id,name FROM tours WHERE id=$1",[id])).rows[0];
 if(!old)throw tmRateError('Tour no encontrado.',404);
 if(old.name===name)return;
 for(const [kind,table] of [['order','purchase_orders'],['sale','sales'],['order_item','purchase_order_items'],['sale_item','sale_items']]){
  await c.query("INSERT INTO tour_document_names(kind,document_id,tour_id,name) SELECT $1,id,tour_id,$3 FROM "+table+" WHERE tour_id=$2"+(kind.endsWith('_item')?" AND NULLIF(BTRIM(description),'') IS NULL":"")+" ON CONFLICT DO NOTHING",[kind,id,old.name]);
 }
 await c.query("UPDATE tours SET name=$1 WHERE id=$2",[name,id]);
}
function tmRateRenameRequests(rows,catalog){
 const byId=new Map(catalog.tours.map(t=>[t.id,t])),requested=new Map(),errors=new Map(),renames=new Map();
 for(const r of rows){
  const code=String(r?.code||'').trim(),name=String(r?.name||'').trim();
  if(!code||!byId.has(code))continue;
  if(!requested.has(code))requested.set(code,new Set());
  requested.get(code).add(name);
 }
 for(const [id,names] of requested){
  const t=byId.get(id);
  if(names.size!==1){errors.set(id,'El mismo código tiene nombres distintos en el archivo. Use un solo nombre en todas sus filas.');continue;}
  const name=[...names][0];
  if(name===t.name)continue;
  if(!name||name.length>400||/[\x00-\x1f]/.test(name)){errors.set(id,'Nombre de tour inválido.');continue;}
  if(catalog.tours.some(x=>x.id!==id&&tmRateName(x.name)===tmRateName(name))){errors.set(id,'El nuevo nombre pertenece a otro tour.');continue;}
  renames.set(id,{oldName:t.name,newName:name});
 }
 for(const [id,r] of renames){
  if([...renames].some(([other,x])=>other!==id&&tmRateName(x.newName)===tmRateName(r.newName)))errors.set(id,'Dos códigos solicitan el mismo nombre nuevo.');
 }
 return {renames,errors};
}

function tmRatePlan(rows,catalog,today){
 if(!Array.isArray(rows)||!rows.length||rows.length>1000)throw tmRateError('El archivo debe contener de 1 a 1000 filas de tarifas.');
 const tours=catalog.tours.map(x=>({...x})),rates=catalog.rates.map(x=>({...x})),out=[],seen=new Map();
 const byId=new Map(tours.map(t=>[t.id,t]));
 const {renames,errors:renameErrors}=tmRateRenameRequests(rows,catalog),renameSeen=new Set();
 // Reserve both original and requested names for this batch.
 const findName=n=>tours.filter(t=>tmRateName(t.name)===tmRateName(n));
 for(let i=0;i<rows.length;i++){
  const r=rows[i]||{},line=Number.isInteger(r.line)&&r.line>=2&&r.line<=1001?r.line:i+2,entry={line,name:String(r.name||'').trim(),action:'error'};
  try{
   const code=String(r.code||'').trim(),name=entry.name,validFrom=r.validFrom,validTo=r.validTo,cost=tmRatePrice(r.cost),salePrice=tmRatePrice(r.salePrice);
   if(!name||name.length>400||/[\x00-\x1f]/.test(name))throw tmRateError('Nombre de tour obligatorio (máximo 400 caracteres).');
   if(!tmRateValidDate(validFrom)||!tmRateValidDate(validTo)||validTo<validFrom)throw tmRateError('Vigencia inválida. Revise las fechas.');
   let t=code?byId.get(code):null;
   if(code&&!t)throw tmRateError('Código no reconocido. Descargue nuevamente el catálogo.');
   const matches=findName(name);
   if(code&&renameErrors.has(code))throw tmRateError(renameErrors.get(code));
   if(!code&&[...renames.values()].some(x=>[x.oldName,x.newName].some(n=>tmRateName(n)===tmRateName(name))))throw tmRateError('Este tour cambia de nombre en el archivo. Indique su código en todas las filas.');
   const rename=code?renames.get(code):null;
   if(!t&&matches.length>1)throw tmRateError('Existen varios tours con ese nombre. Indique el código del tour correcto.');
   if(!t&&matches.length===1)t=matches[0];
   if(t&&(t.active===false||(t.currency&&t.currency!=='USD')))throw tmRateError('Tour inactivo o con moneda distinta de USD. Revise manualmente.');
   const fresh=!t;
   const key=t?t.id:'new:'+tmRateName(name);
   const period=key+'|'+validFrom+'|'+validTo;
   const data={tourId:key,validFrom,validTo,cost,salePrice,active:true};
   Object.assign(entry,{name:rename?.newName||t?.name||name,...data});
   if(seen.has(period)){
    const prior=seen.get(period);
    if(prior.cost!==cost||prior.salePrice!==salePrice)throw tmRateError('El archivo contiene precios distintos para la misma vigencia.');
    entry.action='skip';entry.message='Fila idéntica repetida en el archivo.';out.push(entry);continue;
   }
   const all=rates.filter(x=>x.tourId===key),exact=all.filter(x=>x.validFrom===validFrom&&x.validTo===validTo);
   if(exact.length>1)throw tmRateError('Hay varias tarifas con esta vigencia. Revise manualmente.');
   const old=exact[0];
   if(old&&!old.active)throw tmRateError('Existe una tarifa inactiva con esta vigencia. Revise manualmente.');
   if(old&&old.cost===cost&&old.salePrice===salePrice){entry.action='skip';entry.before=old;entry.message='Sin cambios.';}
   else{
    if(validTo<today)throw tmRateError('No se crean ni modifican vigencias ya vencidas.');
    if(all.some(x=>x.active&&x.id!==old?.id&&tmRateRange(x,data)))throw tmRateError('Se superpone con otra tarifa activa. Ajuste las vigencias manualmente antes de importar.');
    if(fresh){
     const similar=tours.filter(x=>tmRateSimilar(x.name,name)).slice(0,5).map(x=>x.name);
     if(similar.length){entry.warning='Nombre similar a: '+similar.join('; ')+'. Confirme que se trata de un tour distinto.';}
     t={id:key,name,currency:'USD',active:true,hotel_price:salePrice,cost};
     tours.push(t);byId.set(key,t);
    }
    entry.action=fresh?'create_tour':old?'update_rate':'create_rate';
    if(old){entry.before={...old};Object.assign(old,data);}
    else rates.push({...data,id:'planned:'+line});
    entry.message=old?'Actualizar precios de la misma vigencia; no cambia sus fechas.':fresh?'Crear tour y tarifa.':'Crear tarifa sin modificar las anteriores.';
   }
   if(rename&&!renameSeen.has(code)){
    entry.rename=rename;
    if(entry.action==='skip'){entry.action='rename_tour';entry.message='Cambiar únicamente el nombre; no modifica la tarifa.';}
    const similar=tours.filter(x=>x.id!==code&&tmRateSimilar(x.name,rename.newName)).slice(0,5).map(x=>x.name);
    if(similar.length)entry.warning='Nombre similar a: '+similar.join('; ')+'. Confirme que es un tour distinto.';
    renameSeen.add(code);
   }
   seen.set(period,{cost,salePrice});
  }catch(e){entry.action='error';entry.message=e.message;}
  out.push(entry);
 }
 const counts={create_tour:0,create_rate:0,update_rate:0,rename_tour:0,renamed:0,skip:0,error:0,warnings:0};
 for(const x of out){counts[x.action]++;if(x.rename&&x.action!=='error')counts.renamed++;if(x.warning)counts.warnings++;}
 const version=tmRateCrypto.createHash('sha256').update(JSON.stringify({catalog,rows,today,plan:out})).digest('hex');
 return {rows:out,counts,version};
}
app.get('/api/tours-import/catalog', (req,res)=>tmRateTxn(req,res,async c=>({...(await tmRateCatalog(c)),today:tmRateToday()}),true));
app.get('/api/tours-import/history',(req,res)=>tmRateTxn(req,res,async c=>({history:(await c.query("SELECT a.id,a.file_name,a.created_at,a.summary,COALESCE(u.name,'Usuario anterior') AS actor FROM tour_import_audit a LEFT JOIN users u ON u.id=a.actor_id ORDER BY a.id DESC LIMIT 50")).rows}),true));
app.post('/api/tours-import/preview',(req,res)=>tmRateTxn(req,res,async c=>tmRatePlan(req.body?.rows,await tmRateCatalog(c),tmRateToday()),true));
app.post('/api/tours-import/apply',(req,res)=>tmRateTxn(req,res,async c=>{
 const d=req.body||{},file=String(d.fileName||'').trim();
 if(!file||file.length>250||d.confirmed!==true)throw tmRateError('Confirme el archivo y la importación.');
 const plan=tmRatePlan(d.rows,await tmRateCatalog(c),tmRateToday());
 if(plan.version!==d.version)throw tmRateError('El catálogo cambió desde la vista previa. Vuelva a analizar el archivo.',409);
 if(plan.counts.error)throw tmRateError('Corrija todas las filas con errores antes de importar.');
 if(plan.counts.warnings&&d.confirmSimilar!==true)throw tmRateError('Confirme expresamente los nombres similares.');
 if(plan.counts.renamed&&d.confirmRename!==true)throw tmRateError('Confirme expresamente los cambios de nombre.');
 const ids=new Map(),changes=[];
 for(const r of plan.rows){
  if(r.action==='skip')continue;
  let id=ids.get(r.tourId)||r.tourId;
  if(r.action==='create_tour'){id=tmRateCrypto.randomUUID();ids.set(r.tourId,id);await c.query("INSERT INTO tours(id,name,hotel_price,cost,currency,active) VALUES($1,$2,$3,$4,'USD',TRUE)",[id,r.name,r.salePrice,r.cost]);}
  if(r.rename)await tmRateRename(c,id,r.rename.newName);
  let rateId=null;
  if(r.action==='update_rate'){rateId=r.before.id;await c.query("UPDATE tour_rates SET cost=$1,sale_price=$2,updated_at=NOW() WHERE id=$3",[r.cost,r.salePrice,rateId]);}
  else if(r.action!=='rename_tour'){rateId=tmRateCrypto.randomUUID();await c.query("INSERT INTO tour_rates(id,tour_id,valid_from,valid_to,cost,sale_price,active) VALUES($1,$2,$3,$4,$5,$6,TRUE)",[rateId,id,r.validFrom,r.validTo,r.cost,r.salePrice]);}
  changes.push({...r,tourId:id,rateId});
 }
 if(changes.length)await c.query("INSERT INTO tour_import_audit(actor_id,file_name,summary,changes) VALUES($1,$2,$3::jsonb,$4::jsonb)",[req.session.user.id,file,JSON.stringify(plan.counts),JSON.stringify(changes)]);
 return {ok:true,counts:plan.counts,changed:changes.length};
},true));
// Las modificaciones manuales también se serializan con la carga masiva.
function tmRateInput(d){const v={validFrom:d.validFrom,validTo:d.validTo,cost:tmRatePrice(d.cost),salePrice:tmRatePrice(d.salePrice),active:d.active!==false};if(!tmRateValidDate(v.validFrom)||!tmRateValidDate(v.validTo)||v.validFrom>v.validTo)throw tmRateError('Vigencia inválida.');return v;}
function tmRateDto(x){return {id:x.id,tourId:x.tour_id,validFrom:tmRateDate(x.valid_from),validTo:tmRateDate(x.valid_to),cost:Number(x.cost),salePrice:Number(x.sale_price),active:x.active,createdAt:x.created_at,updatedAt:x.updated_at};}
async function tmRateNoOverlap(c,tourId,v,exclude=null){if(!v.active)return;const r=await c.query("SELECT id FROM tour_rates WHERE tour_id=$1 AND active=TRUE AND ($4::uuid IS NULL OR id<>$4) AND $2::date<=valid_to AND $3::date>=valid_from LIMIT 1",[tourId,v.validFrom,v.validTo,exclude]);if(r.rows.length)throw tmRateError('Las fechas se superponen con otra tarifa activa de este tour.',409);}
async function tmRateManualPermission(c,req,p){if(!await tmCorrectionAccess(c,req.session.user.id,p))throw tmRateError('No tiene permiso para modificar tours y tarifas.',403);}
app.post('/api/tour-rates',(req,res)=>tmRateTxn(req,res,async c=>{
 await tmRateManualPermission(c,req,'tours.edit');const d=req.body||{},v=tmRateInput(d);if(!d.tourId)throw tmRateError('Seleccione el tour.');
 await tmRateNoOverlap(c,d.tourId,v);
 const r=await c.query("INSERT INTO tour_rates(id,tour_id,valid_from,valid_to,cost,sale_price,active) VALUES($1,$2,$3,$4,$5,$6,$7) RETURNING *",[tmRateCrypto.randomUUID(),d.tourId,v.validFrom,v.validTo,v.cost,v.salePrice,v.active]);return {rate:tmRateDto(r.rows[0])};
}));
app.put('/api/tour-rates/:id',(req,res)=>tmRateTxn(req,res,async c=>{
 await tmRateManualPermission(c,req,'tours.edit');const v=tmRateInput(req.body||{}),id=req.params.id;
 const old=(await c.query("SELECT * FROM tour_rates WHERE id=$1",[id])).rows[0];if(!old)throw tmRateError('Tarifa no encontrada.',404);
 await tmRateNoOverlap(c,old.tour_id,v,id);
 const r=await c.query("UPDATE tour_rates SET valid_from=$1,valid_to=$2,cost=$3,sale_price=$4,active=$5,updated_at=NOW() WHERE id=$6 RETURNING *",[v.validFrom,v.validTo,v.cost,v.salePrice,v.active,id]);return {rate:tmRateDto(r.rows[0])};
}));
app.patch('/api/tour-rates/:id/status',(req,res)=>tmRateTxn(req,res,async c=>{
 await tmRateManualPermission(c,req,'tours.edit');const active=req.body?.active,id=req.params.id;if(typeof active!=='boolean')throw tmRateError('Estado inválido.');
 const old=(await c.query("SELECT * FROM tour_rates WHERE id=$1",[id])).rows[0];if(!old)throw tmRateError('Tarifa no encontrada.',404);
 await tmRateNoOverlap(c,old.tour_id,{...tmRateDto(old),active},id);
 const r=await c.query("UPDATE tour_rates SET active=$1,updated_at=NOW() WHERE id=$2 RETURNING *",[active,id]);return {rate:tmRateDto(r.rows[0])};
}));
app.post('/api/tours/manual',(req,res)=>tmRateTxn(req,res,async c=>{
 const d=req.body||{},id=d.id||null,name=String(d.name||'').trim();await tmRateManualPermission(c,req,id?'tours.edit':'tours.create');
 if(!name||name.length>400)throw tmRateError('Ingrese un nombre válido.');
 const all=(await c.query("SELECT id,name FROM tours")).rows;
 if(all.some(x=>x.id!==id&&tmRateName(x.name)===tmRateName(name)))throw tmRateError('Ya existe un tour con ese nombre.',409);
 if(id){await tmRateRename(c,id,name);return {ok:true,id};}
 const cost=tmRatePrice(d.cost),price=tmRatePrice(d.salePrice),newId=tmRateCrypto.randomUUID();
 await c.query("INSERT INTO tours(id,name,hotel_price,cost,currency,active) VALUES($1,$2,$3,$4,'USD',TRUE)",[newId,name,price,cost]);
 await c.query("INSERT INTO tour_rates(id,tour_id,valid_from,valid_to,cost,sale_price,active) VALUES($1,$2,'2026-01-01','2026-12-15',$3,$4,TRUE)",[tmRateCrypto.randomUUID(),newId,cost,price]);
 return {ok:true,id:newId};
}));

// ============================================================
// MEDIO DE PAGO EN FACTURAS
// ============================================================
// Migración aditiva y segura.
// Las facturas existentes quedan con payment_method = NULL.
// No modifica importes, OCs, pagos ni ventas históricas.
// ============================================================

(async () => {
  try {

    await pool.query(`
      ALTER TABLE sales
      ADD COLUMN IF NOT EXISTS payment_method TEXT
    `);

    console.log('OK: medio de pago disponible en facturas.');

  } catch (e) {

    console.error(
      'ERROR creando medio de pago en facturas:',
      e.message
    );

  }
})();


const salesControlReady = (async () => {
  try {
    await pool.query(`ALTER TABLE sales ADD COLUMN IF NOT EXISTS gti_reference TEXT`);
    await pool.query(`ALTER TABLE sales ADD COLUMN IF NOT EXISTS receive_status TEXT`);
    await pool.query(`ALTER TABLE sales ADD COLUMN IF NOT EXISTS received_by_user_id UUID REFERENCES users(id)`);
    await pool.query(`ALTER TABLE sales ADD COLUMN IF NOT EXISTS received_at TIMESTAMPTZ`);
    await pool.query(`ALTER TABLE sales ADD COLUMN IF NOT EXISTS receive_note TEXT`);

    await pool.query(`
      UPDATE sales
      SET receive_status='Histórico'
      WHERE receive_status IS NULL
    `);

    await pool.query(`CREATE INDEX IF NOT EXISTS idx_sales_receive_status ON sales(receive_status)`);
    await pool.query(`CREATE INDEX IF NOT EXISTS idx_sales_gti_reference ON sales(gti_reference)`);

    console.log('OK: control de recepción y referencia GTI disponible en ventas.');
  } catch (e) {
    console.error('ERROR preparando control de ventas:', e.message);
    throw e;
  }
})();

app.patch('/api/sales/:id/receive', async (req,res) => {
  if (!req.session.user) return res.status(401).json({error:'No autenticado.'});
  if (!(await tmHasPermission(req,'sales.receive')))
    return res.status(403).json({error:'No tiene permiso para confirmar dinero recibido.'});

  const note=String(req.body?.note||'').trim();
  const expectedTotal=tmCorrectionRound(req.body?.expectedTotal);
  if(req.body?.expectedTotal==null||!Number.isFinite(expectedTotal))return res.status(409).json({error:'Actualice la pantalla para verificar el importe antes de confirmar.'});
  if(note.length>1000)
    return res.status(400).json({error:'La observación es demasiado extensa.'});

  try {
    await salesControlReady;
    const r=await pool.query(`
      UPDATE sales
      SET receive_status='Recibido',
          received_by_user_id=$1,
          received_at=NOW(),
          receive_note=$2
      WHERE id=$3 AND receive_status='Pendiente' AND total=$4
      RETURNING id,number,receive_status,received_at,total,currency
    `,[req.session.user.id,note||null,req.params.id,expectedTotal]);

    if(!r.rows.length)
      return res.status(409).json({error:'La factura cambió de importe, ya fue recibida o pertenece al historial anterior. Actualice la pantalla.'});

    res.json({ok:true,sale:r.rows[0]});
  } catch(e) {
    console.error('Error confirmando dinero de venta:',e);
    res.status(500).json({error:'No fue posible confirmar el dinero recibido.'});
  }
});

// Edición de facturas: únicamente el permiso explícito de Ventas o administrador.
// El guardado general ya no modifica facturas existentes.
app.patch('/api/sales/:id', async (req,res) => {
  if (!req.session.user) return res.status(401).json({error:'No autenticado.'});
  let client;
  try {
    const access=await pool.query(`
      SELECT u.role,u.active,EXISTS(
        SELECT 1 FROM user_permissions p
        WHERE p.user_id=u.id AND p.permission='sales.edit' AND p.allowed=true
      ) AS can_edit
      FROM users u WHERE u.id=$1
    `,[req.session.user.id]);
    const user=access.rows[0];
    if(!user?.active || (user.role!=='admin'&&!user.can_edit))
      return res.status(403).json({error:'No tiene permiso para editar facturas de Tours.'});

    const d=req.body||{};
    const discount=Number(d.discount);
    const taxRate=Number(d.taxRate);
    const method=String(d.paymentMethod||'').trim();
    if(!Number.isFinite(discount)||discount<0||discount>100||![0,13].includes(taxRate)||
       !['','Cash','Tarjeta','Compra Click'].includes(method))
      return res.status(400).json({error:'Revise el descuento, impuesto y medio de pago.'});

    client=await pool.connect();
    await client.query('BEGIN');
    const existing=await client.query('SELECT id,passengers,total,receive_status,payment_method,unit_price,subtotal,discount_percent,discount_amount,taxable_amount,tax_rate,tax_amount FROM sales WHERE id=$1 FOR UPDATE',[req.params.id]);
    if(!existing.rows.length){
      await client.query('ROLLBACK');
      return res.status(404).json({error:'Factura no encontrada.'});
    }
    const sale=existing.rows[0];
    const linked=(await client.query('SELECT customer_quote FROM purchase_orders WHERE sale_id=$1 OR operation_number=(SELECT operation_number FROM sales WHERE id=$1)',[sale.id])).rows;
    if(linked.some(x=>x.customer_quote)){
      const previous=(await client.query('SELECT discount_percent,tax_rate,unit_price FROM sales WHERE id=$1',[sale.id])).rows[0];
      const previousItems=(await client.query('SELECT id,unit_price,subtotal FROM sale_items WHERE sale_id=$1 AND active=TRUE ORDER BY position,created_at,id',[sale.id])).rows;
      const submitted=Array.isArray(d.items)?d.items:[];
      if(discount!==Number(previous.discount_percent)||taxRate!==Number(previous.tax_rate)||(previousItems.length?(submitted.length!==previousItems.length||previousItems.some(x=>!submitted.some(y=>y.id===x.id&&Number(y.unitPrice)===Number(x.unit_price)))):Number(d.unitPrice)!==Number(previous.unit_price))){await client.query('ROLLBACK');return res.status(409).json({error:'Los importes de esta factura están vinculados a la OC. Utilice Modificar OC facturada para cambios financieros.'});}
      // With a linked quote, operational payment-method changes cannot recalculate monetary values.
      const reset=sale.receive_status==='Recibido'&&String(method||'')!==String(sale.payment_method||'');
      await client.query(`UPDATE sales SET payment_method=$1,receive_status=CASE WHEN $3 THEN 'Pendiente' ELSE receive_status END,received_by_user_id=CASE WHEN $3 THEN NULL ELSE received_by_user_id END,received_at=CASE WHEN $3 THEN NULL ELSE received_at END,receive_note=CASE WHEN $3 THEN NULL ELSE receive_note END WHERE id=$2`,[method||null,sale.id,reset]);
      await client.query('COMMIT');
      return res.json({ok:true,sale:{unitPrice:Number(sale.unit_price),subtotal:Number(sale.subtotal),discount:Number(sale.discount_percent),discountAmount:Number(sale.discount_amount),taxableAmount:Number(sale.taxable_amount),taxRate:Number(sale.tax_rate),tax:Number(sale.tax_amount),total:Number(sale.total),paymentMethod:method,...(reset?{receiveStatus:'Pendiente',receivedBy:'',receivedAt:null,receiveNote:''}:{})},items:previousItems.map(x=>({id:x.id,unitPrice:Number(x.unit_price),subtotal:Number(x.subtotal)}))});
    }
    const details=await client.query(`
      SELECT id,quantity,unit_price,position FROM sale_items
      WHERE sale_id=$1 AND active=TRUE ORDER BY position,created_at,id FOR UPDATE
    `,[sale.id]);

    const invalid=async(message)=>{
      await client.query('ROLLBACK');
      return res.status(400).json({error:message});
    };
    const round=v=>Math.round(v*100)/100;
    const validPrice=v=>Number.isFinite(v)&&v>0&&v<=100000000;
    let subtotal=0,unitPrice=0;
    const edited=[];
    if(details.rows.length){
      const items=Array.isArray(d.items)?d.items:[];
      const prices=new Map(items.map(x=>[String(x.id),Number(x.unitPrice)]));
      if(items.length!==details.rows.length||prices.size!==items.length||
         details.rows.some(x=>!validPrice(prices.get(String(x.id)))))
        return await invalid('Revise los precios de los servicios. Si la factura cambió, actualice la página.');

      for(const item of details.rows){
        const price=prices.get(String(item.id));
        const line=Number(item.quantity)*price;
        subtotal+=line;
        edited.push({id:item.id,unitPrice:price,subtotal:round(line)});
      }
      unitPrice=edited[0].unitPrice;
    }else{
      unitPrice=Number(d.unitPrice);
      if(!validPrice(unitPrice))return await invalid('Ingrese un precio de venta válido.');
      subtotal=Number(sale.passengers||1)*unitPrice;
    }
    subtotal=round(subtotal);
    const discountAmount=round(subtotal*discount/100);
    const taxableAmount=round(subtotal-discountAmount);
    const tax=round(taxableAmount*taxRate/100);
    const total=round(taxableAmount+tax);

    const reset=sale.receive_status==='Recibido'&&(!tmCorrectionSameMoney(total,sale.total)||String(method||'')!==String(sale.payment_method||''));
    for(const item of edited){
      await client.query(`
        UPDATE sale_items SET unit_price=$1,subtotal=$2,updated_at=NOW()
        WHERE id=$3 AND sale_id=$4 AND active=TRUE
      `,[item.unitPrice,item.subtotal,item.id,sale.id]);
    }

    await client.query(`
      UPDATE sales SET unit_price=$1,subtotal=$2,discount_percent=$3,
        discount_amount=$4,taxable_amount=$5,tax_rate=$6,tax_amount=$7,
        total=$8,payment_method=$9,receive_status=CASE WHEN $11 THEN 'Pendiente' ELSE receive_status END,received_by_user_id=CASE WHEN $11 THEN NULL ELSE received_by_user_id END,received_at=CASE WHEN $11 THEN NULL ELSE received_at END,receive_note=CASE WHEN $11 THEN NULL ELSE receive_note END
      WHERE id=$10
    `,[unitPrice,subtotal,discount,discountAmount,taxableAmount,taxRate,tax,total,method||null,sale.id,reset]);
    await client.query('COMMIT');
    res.json({ok:true,sale:{unitPrice,subtotal,discount,discountAmount,taxableAmount,taxRate,tax,total,paymentMethod:method,...(reset?{receiveStatus:'Pendiente',receivedBy:'',receivedAt:null,receiveNote:''}:{})},items:edited});
  } catch(e) {
    if(client)await client.query('ROLLBACK').catch(()=>{});
    console.error('Error editando factura de Tours:',e);
    res.status(500).json({error:'No fue posible actualizar la factura.'});
  } finally {
    if(client)client.release();
  }
});

app.get('/api/health', async (req,res) => {
  try { const r=await q('SELECT NOW() AS now'); res.json({ok:true, database:true, time:r.rows[0].now}); }
  catch(e){ res.status(500).json({ok:false,error:'Database connection failed'}); }
});

async function getState(client) {
  const [clients,suppliers,sellers,tours,orders,sales,payments,links,sequences,settings,users,orderItems,saleItems,documentNames] = await Promise.all([
    client.query(`SELECT id,name,type,phone,email,currency,notes,active FROM clients ORDER BY name`),
    client.query(`SELECT id,name,contact,phone,email,notes,active FROM suppliers ORDER BY name`),
    client.query(`SELECT id,name,email,phone,commission_rate,active FROM sellers ORDER BY name`),
    client.query(`
      SELECT
        t.id,
        t.name,
        t.hotel_price,
        t.cost,
        t.currency,
        t.active,
        rate.cost AS current_rate_cost,
        rate.sale_price AS current_rate_sale_price,
        rate.valid_from AS current_rate_from,
        rate.valid_to AS current_rate_to,
        rate.active AS current_rate_active
      FROM tours t
      LEFT JOIN LATERAL (
        SELECT
          tr.cost,
          tr.sale_price,
          tr.valid_from,
          tr.valid_to,
          tr.active
        FROM tour_rates tr
        WHERE tr.tour_id = t.id
          AND tr.active = TRUE
          AND (NOW() AT TIME ZONE 'America/Costa_Rica')::date BETWEEN tr.valid_from AND tr.valid_to
        ORDER BY tr.valid_from DESC
        LIMIT 1
      ) rate ON TRUE
      ORDER BY t.name
    `),
    client.query(`SELECT id,number,operation_number,client_id,supplier_id,seller_id,tour_id,client_name,issue_date,service_date,service_time,pickup_place,drop_off,passengers,unit_cost,subtotal,tax_rate,tax_amount,total,currency,notes,payment_status,payment_date,payment_receipt,sale_id,updated_at,updated_by_user_id,status,cancellation_reason,cancellation_notes,cancelled_at,cancelled_by_user_id,customer_quote FROM purchase_orders ORDER BY number DESC`),
    client.query(`SELECT id,number,operation_number,client_id,seller_id,tour_id,client_name,service_date,passengers,unit_price,subtotal,discount_percent,discount_amount,taxable_amount,tax_rate,tax_amount,total,currency,payment_method,gti_reference,receive_status,received_by_user_id,received_at,receive_note FROM sales ORDER BY number DESC`),
    client.query(`SELECT id,number,supplier_id,payment_date,receipt_number,total,notes,is_prepayment FROM payments ORDER BY number DESC`),
    client.query(`SELECT payment_id,purchase_order_id,amount FROM payment_purchase_orders`),
    client.query(`SELECT code,current_value FROM sequences`),
    client.query(`SELECT commercial_name,legal_name,legal_id,phone,whatsapp,email,address,default_tax_rate FROM company_settings WHERE id=1`),
    client.query(`SELECT id,name,email,role,active FROM users ORDER BY name`),
    client.query(`
      SELECT
        id,
        purchase_order_id,
        tour_id,
        description,
        quantity,
        unit_cost,
        subtotal,
        tax_rate,
        tax_amount,
        total,
        position,
        active,
        created_at,
        updated_at
      FROM purchase_order_items
      WHERE active = TRUE
      ORDER BY purchase_order_id, position, created_at, id
    `),
    client.query(`
      SELECT
        id,
        sale_id,
        tour_id,
        description,
        quantity,
        unit_price,
        subtotal,
        position,
        active,
        created_at,
        updated_at
      FROM sale_items
      WHERE active = TRUE
      ORDER BY sale_id, position, created_at, id
    `),
    client.query('SELECT kind,document_id,tour_id,name FROM tour_document_names')
  ]);
  const byId = (rows) => Object.fromEntries(rows.map(r=>[r.id,r]));
  const cs=byId(clients.rows), ss=byId(suppliers.rows), vs=byId(sellers.rows), ts=byId(tours.rows);
  const usersById=byId(users.rows);
  const savedNames=new Map(documentNames.rows.map(x=>[x.kind+'|'+x.document_id+'|'+x.tour_id,x.name]));
  const savedName=(kind,id,tourId)=>savedNames.get(kind+'|'+id+'|'+tourId)||'';

  const orderItemsByOrder = {};

  for (const item of orderItems.rows) {
    if (!orderItemsByOrder[item.purchase_order_id]) {
      orderItemsByOrder[item.purchase_order_id] = [];
    }

    orderItemsByOrder[item.purchase_order_id].push({
      id: item.id,
      tourId: item.tour_id,
      tour: item.description || savedName('order_item',item.id,item.tour_id) || ts[item.tour_id]?.name || '',
      description: item.description || '',
      quantity: Number(item.quantity || 0),
      unitCost: Number(item.unit_cost || 0),
      subtotal: Number(item.subtotal || 0),
      taxRate: Number(item.tax_rate || 0),
      tax: Number(item.tax_amount || 0),
      total: Number(item.total || 0),
      position: Number(item.position || 0),
      createdAt: item.created_at,
      updatedAt: item.updated_at
    });
  }

  const saleItemsBySale = {};

  for (const item of saleItems.rows) {

    if (!saleItemsBySale[item.sale_id]) {
      saleItemsBySale[item.sale_id] = [];
    }

    saleItemsBySale[item.sale_id].push({
      id: item.id,
      tourId: item.tour_id,
      tour: item.description || savedName('sale_item',item.id,item.tour_id) || ts[item.tour_id]?.name || '',
      description: item.description || '',
      quantity: Number(item.quantity || 0),
      unitPrice: Number(item.unit_price || 0),
      subtotal: Number(item.subtotal || 0),
      position: Number(item.position || 0),
      createdAt: item.created_at,
      updatedAt: item.updated_at
    });
  }

  return {
    clients: clients.rows.map(x=>({id:x.id,name:x.name,type:x.type||'',phone:x.phone||'',email:x.email||'',currency:x.currency||'USD',notes:x.notes||''})),
    suppliers: suppliers.rows.map(x=>({id:x.id,name:x.name,contact:x.contact||'',phone:x.phone||'',email:x.email||'',notes:x.notes||''})),
    sellers: sellers.rows.map(x=>({id:x.id,name:x.name,email:x.email||'',phone:x.phone||'',commissionRate:Number(x.commission_rate||0)})),
    tours: tours.rows.map(x=>({
      id:x.id,
      name:x.name,
      hotel:Number(
        x.current_rate_sale_price ??
        x.hotel_price ??
        0
      ),
      cost:Number(
        x.current_rate_cost ??
        x.cost ??
        0
      ),
      currency:x.currency||'USD',
      currentRateFrom:x.current_rate_from,
      currentRateTo:x.current_rate_to,
      currentRateActive:x.current_rate_active
    })),
    orders: orders.rows.map(x=>({customerQuote:x.customer_quote||null,id:x.id,number:x.number,op:x.operation_number,clientId:x.client_id,client:cs[x.client_id]?.name||'',supplierId:x.supplier_id,sellerId:x.seller_id,tourId:x.tour_id,customerName:x.client_name,issueDate:x.issue_date,serviceDate:x.service_date,time:x.service_time,place:x.pickup_place||'',dropOff:x.drop_off||'',pax:x.passengers,unitCost:Number(x.unit_cost||0),subtotal:Number(x.subtotal||0),taxRate:Number(x.tax_rate ?? 13),tax:Number(x.tax_amount||0),total:Number(x.total||0),currency:x.currency||'USD',notes:x.notes||'',paymentStatus:x.payment_status||'Pendiente',paymentDate:x.payment_date,paymentReceipt:x.payment_receipt,saleId:x.sale_id,status:x.status||'active',cancellationReason:x.cancellation_reason||'',cancellationNotes:x.cancellation_notes||'',cancelledAt:x.cancelled_at||null,cancelledByUserId:x.cancelled_by_user_id||null,cancelledByUser:usersById[x.cancelled_by_user_id]?.name||'',updatedAt:x.updated_at,updatedByUserId:x.updated_by_user_id||null,updatedByUser:usersById[x.updated_by_user_id]?.name||'',seller:vs[x.seller_id]?.name||'',tour:savedName('order',x.id,x.tour_id)||ts[x.tour_id]?.name||'',items:orderItemsByOrder[x.id]||[]})),
    sales: sales.rows.map(x=>({id:x.id,number:x.number,op:x.operation_number,orderId:orders.rows.find(o=>o.sale_id===x.id)?.id||null,clientId:x.client_id,customerName:x.client_name,tourId:x.tour_id,tour:savedName('sale',x.id,x.tour_id)||ts[x.tour_id]?.name||'',sellerId:x.seller_id,seller:vs[x.seller_id]?.name||'',serviceDate:x.service_date,pax:x.passengers,unitPrice:Number(x.unit_price||0),discount:Number(x.discount_percent||0),subtotal:Number(x.subtotal||0),discountAmount:Number(x.discount_amount||0),taxableAmount:Number(x.taxable_amount||0),taxRate:Number(x.tax_rate ?? 13),tax:Number(x.tax_amount||0),total:Number(x.total||0),currency:x.currency||'USD',paymentMethod:x.payment_method||'',gtiReference:x.gti_reference||'',receiveStatus:x.receive_status||'Histórico',receivedBy:usersById[x.received_by_user_id]?.name||'',receivedAt:x.received_at,receiveNote:x.receive_note||'',items:saleItemsBySale[x.id]||[]})),
    payments: payments.rows.map(x=>({id:x.id,number:x.number,supplierId:x.supplier_id,date:x.payment_date,receipt:x.receipt_number,total:Number(x.total||0),notes:x.notes||'',prepayment:x.is_prepayment,orderIds:links.rows.filter(l=>l.payment_id===x.id).map(l=>l.purchase_order_id)})),
    users: users.rows.map(x=>({id:x.id,name:x.name,email:x.email,role:x.role,active:x.active})),
    seq: Object.fromEntries(sequences.rows.map(x=>[x.code,Number(x.current_value)])),
    company: settings.rows[0] ? {commercial:settings.rows[0].commercial_name,legal:settings.rows[0].legal_name,id:settings.rows[0].legal_id,phone:settings.rows[0].phone,whatsapp:settings.rows[0].whatsapp,email:settings.rows[0].email,address:settings.rows[0].address,tax:Number(settings.rows[0].default_tax_rate||13)} : null
  };
}

async function replaceState(client, db, actorId) {
  await client.query('BEGIN');
  try {
    // IMPORTANTE:
    // Esta función ya NO elimina registros existentes.
    // Solo crea o actualiza los registros recibidos.
    // PostgreSQL queda como fuente permanente de información.

    for (const x of (db.clients || [])) {
      await client.query(`
        INSERT INTO clients(id,name,type,phone,email,currency,notes,active)
        VALUES($1,$2,$3,$4,$5,$6,$7,TRUE)
        ON CONFLICT(id) DO UPDATE SET
          name=EXCLUDED.name,
          type=EXCLUDED.type,
          phone=EXCLUDED.phone,
          email=EXCLUDED.email,
          currency=EXCLUDED.currency,
          notes=EXCLUDED.notes
      `,[x.id,x.name,x.type||null,x.phone||null,x.email||null,x.currency||'USD',x.notes||null]);
    }

    for (const x of (db.suppliers || [])) {
      await client.query(`
        INSERT INTO suppliers(id,name,contact,phone,email,notes,active)
        VALUES($1,$2,$3,$4,$5,$6,TRUE)
        ON CONFLICT(id) DO UPDATE SET
          name=EXCLUDED.name,
          contact=EXCLUDED.contact,
          phone=EXCLUDED.phone,
          email=EXCLUDED.email,
          notes=EXCLUDED.notes
      `,[x.id,x.name,x.contact||null,x.phone||null,x.email||null,x.notes||null]);
    }

    for (const x of (db.sellers || [])) {
      await client.query(`
        INSERT INTO sellers(id,name,email,phone,commission_rate,active)
        VALUES($1,$2,$3,$4,$5,TRUE)
        ON CONFLICT(id) DO UPDATE SET
          name=EXCLUDED.name,
          email=EXCLUDED.email,
          phone=EXCLUDED.phone,
          commission_rate=EXCLUDED.commission_rate
      `,[x.id,x.name,x.email||null,x.phone||null,Number(x.commissionRate||0)]);
    }

    // Tours y tarifas se modifican únicamente por sus rutas individuales y de importación.

    // ========================================================
    // PROTECCION DE FACTURACION DE OCs CANCELADAS
    // ========================================================
    //
    // Las facturas se reciben mediante /api/state.
    // Antes de insertar o actualizar ventas, verificamos contra
    // PostgreSQL que ninguna venta NUEVA esté vinculada a una
    // orden de compra cancelada.
    //
    // Las facturas históricas ya existentes no se alteran.
    // ========================================================

    const incomingSales = db.sales || [];
    const existingSaleIds = new Set();
    const newSaleOrders = new Map();
    const incomingSaleIds = incomingSales.map(x=>x.id).filter(Boolean);
    if (incomingSaleIds.length) {
      const existingSales = await client.query('SELECT id FROM sales WHERE id=ANY($1::uuid[])',[incomingSaleIds]);
      for (const row of existingSales.rows) existingSaleIds.add(row.id);
    }
    const newSales = incomingSales.filter(x=>x.id&&!existingSaleIds.has(x.id));
    if (newSales.length) {
      const access=await client.query(`
        SELECT u.role,u.active,EXISTS(
          SELECT 1 FROM user_permissions p
          WHERE p.user_id=u.id AND p.permission='sales.create' AND p.allowed=true
        ) AS can_create FROM users u WHERE u.id=$1
      `,[actorId]);
      const user=access.rows[0];
      if(!user?.active||(user.role!=='admin'&&!user.can_create)){
        const err=new Error('No tiene permiso para generar facturas de Tours.');err.httpStatus=403;throw err;
      }
    }
    for (const sale of newSales) {
      const linkedOrder=(db.orders||[]).find(o=>o.id===sale.orderId||o.saleId===sale.id);
      if(!linkedOrder?.id){const err=new Error('La factura requiere una OC existente.');err.httpStatus=409;throw err;}
      const orderCheck=await client.query(`
        SELECT * FROM purchase_orders WHERE id=$1 FOR UPDATE
      `,[linkedOrder.id]);
      const order=orderCheck.rows[0];
      if(!order||order.status==='cancelled'||order.sale_id||order.operation_number!==sale.op||
          [...newSaleOrders.values()].includes(linkedOrder.id)){
        const err=new Error('La OC no existe, está cancelada, ya tiene factura o no coincide con la operación. Actualice la pantalla.');
        err.httpStatus=409;throw err;
      }
      const already=await tmCorrectionFindSale(client,order);
      if(already)throw tmCorrectionError('La OC ya tiene factura. Actualice la pantalla.');
      const source=(await client.query("SELECT p.tour_id,COALESCE(NULLIF(BTRIM(p.description),''),(SELECT n.name FROM tour_document_names n WHERE n.kind='order_item' AND n.document_id=p.id AND n.tour_id=p.tour_id),(SELECT t.name FROM tours t WHERE t.id=p.tour_id),'Servicio') AS description,p.quantity FROM purchase_order_items p WHERE p.purchase_order_id=$1 AND p.active=TRUE ORDER BY p.position,p.created_at,p.id FOR UPDATE OF p",[order.id])).rows;
      if(!source.length){
        const t=(await client.query("SELECT COALESCE((SELECT n.name FROM tour_document_names n WHERE n.kind='order' AND n.document_id=$2 AND n.tour_id=t.id),t.name) AS name FROM tours t WHERE t.id=$1",[order.tour_id,order.id])).rows[0];
        source.push({tour_id:order.tour_id,description:t?.name||'Servicio',quantity:order.passengers});
      }
      const sent=Array.isArray(sale.items)?sale.items:[];
      if(!tmCorrectionLinesMatch(source,sent)||sale.clientId!==order.client_id||sale.sellerId!==order.seller_id||String(sale.customerName||'').trim()!==String(order.client_name||'').trim()||tmCorrectionDate(sale.serviceDate)!==tmCorrectionDate(order.service_date)||(order.currency||'USD')!=='USD')
        throw tmCorrectionError('Los servicios o datos de la OC cambiaron. Actualice la pantalla antes de facturar.');
      for(let i=0;i<source.length;i++){sent[i].description=source[i].description;sent[i].tour=source[i].description;sent[i].position=i;}
      for(const item of sale.items){tmOCScaled(item.quantity,.01,100000,'Cantidad');tmOCScaled(item.unitPrice,.01,100000000,'Precio de venta');}
      tmOCValidateInvoice(order.customer_quote,sale);
      const discount=tmOCScaled(sale.discount??0,0,100,'Descuento')/100,taxRate=Number(sale.taxRate??13);
      if(![0,13].includes(taxRate))throw tmCorrectionError('IVA de venta inválido.',400);
      tmOCSaleTotals(sale.items,discount,taxRate);
      sale.currency='USD';
      newSaleOrders.set(sale.id,linkedOrder.id);
    }

    for (const x of incomingSales) {

      // Nunca editar una factura existente desde el estado general.
      // Los navegadores envían también facturas ajenas al cambio actual.
      if (existingSaleIds.has(x.id)) continue;
      const isNewSale = true;
      const paymentMethod = String(x.paymentMethod||'').trim();
      const gtiReference = String(x.gtiReference||'').trim();

      if (
        isNewSale &&
        (paymentMethod === 'Tarjeta' || paymentMethod === 'Compra Click') &&
        !gtiReference
      ) {
        const err = new Error('La referencia GTI es obligatoria para Tarjeta y Compra Click.');
        err.code = 'GTI_REFERENCE_REQUIRED';
        throw err;
      }

      if (gtiReference.length > 250) {
        const err = new Error('La referencia GTI es demasiado extensa.');
        err.code = 'GTI_REFERENCE_TOO_LONG';
        throw err;
      }

      // ======================================================
      // TOTALES AUTORITATIVOS PARA FACTURAS CON ITEMS
      // ======================================================
      //
      // Las facturas históricas sin items continúan usando
      // exactamente sus campos originales.
      //
      if (Array.isArray(x.items) && x.items.length) {

        let subtotalItems = 0;
        let totalPassengers = 0;

        for (const item of x.items) {

          const quantity =
            Number(item?.quantity || 0);

          const unitPrice =
            Number(item?.unitPrice || 0);

          if (!(quantity > 0)) {
            const err = new Error(
              'La cantidad de cada servicio facturado debe ser mayor que cero.'
            );
            err.code = 'SALE_ITEM_INVALID_QUANTITY';
            throw err;
          }

          if (unitPrice < 0) {
            const err = new Error(
              'El precio de venta de un servicio no puede ser negativo.'
            );
            err.code = 'SALE_ITEM_INVALID_PRICE';
            throw err;
          }

          subtotalItems += tmOCLineCents(quantity,unitPrice)/100;
          totalPassengers += quantity;
        }

        subtotalItems =
          Math.round(subtotalItems * 100) / 100;

        const discountPercent=tmOCScaled(x.discount??0,0,100,'Descuento')/100;
        if(![0,13].includes(Number(x.taxRate??13)))throw tmCorrectionError('IVA de venta inválido.',400);

        const discountAmount=tmOCPercentCents(Math.round(subtotalItems*100),discountPercent)/100;

        const taxableAmount =
          Math.round(
            (subtotalItems - discountAmount) *
            100
          ) / 100;

        const taxRate =
          Number(x.taxRate || 0) > 0
            ? 13
            : 0;

        const taxAmount=tmOCPercentCents(Math.round(taxableAmount*100),taxRate)/100;

        const total =
          Math.round(
            (taxableAmount + taxAmount) *
            100
          ) / 100;

        const firstItem =
          x.items[0] || {};

        // Campos principales de sales se mantienen también
        // por compatibilidad con reportes históricos.
        x.tourId =
          firstItem.tourId ||
          x.tourId ||
          null;

        x.pax =
          totalPassengers;

        x.unitPrice =
          Number(firstItem.unitPrice || 0);

        x.subtotal =
          subtotalItems;

        x.discount =
          discountPercent;

        x.discountAmount =
          discountAmount;

        x.taxableAmount =
          taxableAmount;

        x.taxRate =
          taxRate;

        x.tax =
          taxAmount;

        x.total =
          total;
      }
      const insertedSale = await client.query(`
        INSERT INTO sales(
          id,number,operation_number,client_id,seller_id,tour_id,client_name,
          service_date,passengers,unit_price,subtotal,discount_percent,
          discount_amount,taxable_amount,tax_rate,tax_amount,total,currency,payment_method,
          gti_reference,receive_status
        )
        VALUES($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16,$17,$18,$19,$20,$21)
        ON CONFLICT(id) DO NOTHING
      `,[
        x.id,x.number,x.op,x.clientId,x.sellerId,x.tourId,x.customerName,
        x.serviceDate,x.pax||1,Number(x.unitPrice||0),Number(x.subtotal||0),
        Number(x.discount||0),Number(x.discountAmount||0),
        Number(x.taxableAmount||((x.subtotal||0)-(x.discountAmount||0))),
        Number(x.taxRate ?? 13),Number(x.tax||0),Number(x.total||0),
        x.currency||'USD',
        x.paymentMethod||null,
        gtiReference||null,
        isNewSale ? 'Pendiente' : (x.receiveStatus||'Histórico')
      ]);

      // Si otra sesión insertó el mismo ID, no tocar sus líneas.
      if (!insertedSale.rowCount) continue;

      // ======================================================
      // DETALLE DE SERVICIOS DE FACTURA
      // ======================================================
      //
      // Solo procesa items cuando la factura los trae.
      // Las facturas históricas sin items permanecen intactas.
      //
      if (Array.isArray(x.items)) {

        const incomingItemIds = [];

        for (let i = 0; i < x.items.length; i++) {

          const item = x.items[i] || {};

          const itemId =
            item.id ||
            require('crypto').randomUUID();

          const quantity =
            Number(item.quantity || 0);

          const unitPrice =
            Number(item.unitPrice || 0);

          if (!(quantity > 0)) {
            const err = new Error(
              'La cantidad de cada servicio facturado debe ser mayor que cero.'
            );
            err.code = 'SALE_ITEM_INVALID_QUANTITY';
            throw err;
          }

          if (unitPrice < 0) {
            const err = new Error(
              'El precio de venta de un servicio no puede ser negativo.'
            );
            err.code = 'SALE_ITEM_INVALID_PRICE';
            throw err;
          }

          const tourId =
            item.tourId || null;

          let description =
            String(
              item.description ||
              item.tour ||
              ''
            ).trim();

          // Si hay tour_id, el servidor obtiene el nombre real.
          if (tourId) {

            const tourResult = await client.query(
              `
                SELECT name
                FROM tours
                WHERE id=$1
                LIMIT 1
              `,
              [tourId]
            );

            if (!tourResult.rows.length) {
              const err = new Error(
                'Uno de los servicios de la factura no existe.'
              );
              err.code = 'SALE_ITEM_TOUR_NOT_FOUND';
              throw err;
            }

            description = description || tourResult.rows[0].name;
          }

          if (!description) {
            const err = new Error(
              'Cada línea de factura debe tener una descripción.'
            );
            err.code = 'SALE_ITEM_DESCRIPTION_REQUIRED';
            throw err;
          }

          const subtotal = tmOCLineCents(quantity,unitPrice)/100;

          incomingItemIds.push(itemId);

          const insertedItem = await client.query(
            `
              INSERT INTO sale_items(
                id,
                sale_id,
                tour_id,
                description,
                quantity,
                unit_price,
                subtotal,
                position,
                active,
                updated_at
              )
              VALUES(
                $1,$2,$3,$4,$5,$6,$7,$8,TRUE,NOW()
              )
              ON CONFLICT(id) DO NOTHING
            `,
            [
              itemId,
              x.id,
              tourId,
              description,
              quantity,
              unitPrice,
              subtotal,
              Number(
                item.position ?? i
              )
            ]
          );

          if (!insertedItem.rowCount) {
            throw new Error('El identificador de una línea de factura ya existe. Actualice la página.');
          }

          // Mantener el mismo ID también en memoria durante
          // esta petición, para evitar duplicarlo si el estado
          // vuelve a guardarse antes de una recarga completa.
          item.id = itemId;
          item.description = description;
          item.quantity = quantity;
          item.unitPrice = unitPrice;
          item.subtotal = subtotal;
          item.position =
            Number(item.position ?? i);
        }

        // Si se está editando una factura moderna, cualquier
        // línea anteriormente existente que ya no venga en
        // items[] se conserva físicamente pero queda inactiva.
        if (incomingItemIds.length) {

          await client.query(
            `
              UPDATE sale_items
              SET
                active=FALSE,
                updated_at=NOW()
              WHERE sale_id=$1
                AND active=TRUE
                AND NOT (id = ANY($2::uuid[]))
            `,
            [
              x.id,
              incomingItemIds
            ]
          );

        } else {

          // items: [] explícito significa que la factura moderna
          // ya no contiene líneas activas.
          await client.query(
            `
              UPDATE sale_items
              SET
                active=FALSE,
                updated_at=NOW()
              WHERE sale_id=$1
                AND active=TRUE
            `,
            [x.id]
          );
        }
      }

    }

    // Las OC solo se crean, editan, cancelan o eliminan por sus rutas protegidas.
    // El estado general únicamente vincula una factura nueva, validada y bloqueada arriba.
    for (const [saleId,orderId] of newSaleOrders) {
      const link=await client.query(`
        UPDATE purchase_orders SET sale_id=$1
        WHERE id=$2 AND sale_id IS NULL AND COALESCE(status,'active')='active'
      `,[saleId,orderId]);
      if(link.rowCount!==1){
        const err=new Error('No se pudo vincular la factura a la OC. Actualice la pantalla.');
        err.httpStatus=409;throw err;
      }
    }

    for (const x of (db.payments || [])) {
      await client.query(`
        INSERT INTO payments(id,number,supplier_id,payment_date,receipt_number,total,notes)
        VALUES($1,$2,$3,$4,$5,$6,$7)
        ON CONFLICT(id) DO UPDATE SET
          supplier_id=EXCLUDED.supplier_id,
          payment_date=EXCLUDED.payment_date,
          receipt_number=EXCLUDED.receipt_number,
          total=EXCLUDED.total,
          notes=EXCLUDED.notes
      `,[x.id,x.number,x.supplierId,x.date,x.receipt,Number(x.total||0),x.notes||null]);
    }

    // Nunca reconstruir vínculos: otra sesión podría haber pagado una OC.

    for (const p of (db.payments || [])) {
      for (const oid of (p.orderIds || [])) {
        const o=(db.orders || []).find(z=>z.id===oid);
        if(o) {
          await client.query(`
            INSERT INTO payment_purchase_orders(payment_id,purchase_order_id,amount)
            SELECT $1,$2,$3 WHERE NOT EXISTS (
              SELECT 1 FROM payment_purchase_orders WHERE payment_id=$1 AND purchase_order_id=$2)
          `,[p.id,oid,Number(o.total||0)]);
        }
      }
    }

    // Los consecutivos nunca deben retroceder.
    for (const [code,val] of Object.entries(db.seq || {})) {
      await client.query(`
        INSERT INTO sequences(code,current_value)
        VALUES($1,$2)
        ON CONFLICT(code)
        DO UPDATE SET current_value=GREATEST(sequences.current_value,EXCLUDED.current_value)
      `,[code,Number(val||0)]);
    }

    if (db.company) {
      await client.query(`
        UPDATE company_settings
        SET commercial_name=$1,
            legal_name=$2,
            legal_id=$3,
            phone=$4,
            whatsapp=$5,
            email=$6,
            address=$7,
            default_tax_rate=$8
        WHERE id=1
      `,[
        db.company.commercial,
        db.company.legal,
        db.company.id,
        db.company.phone,
        db.company.whatsapp,
        db.company.email,
        db.company.address,
        Number(db.company.tax||13)
      ]);
    }

    await client.query('COMMIT');

  } catch(e) {
    await client.query('ROLLBACK');
    throw e;
  }
}

app.get('/api/state', async (req,res)=>{
  if(!req.session.user) return res.status(401).json({error:'No autenticado.'});
  const client=await pool.connect();
  try { await accountsPayableReady; res.json(await getState(client)); }
  catch(e){ console.error(e); res.status(500).json({error:'No se pudo leer la base de datos'}); }
  finally{client.release();}
});

app.put('/api/state', async (req,res)=>{
  if(!req.session.user) return res.status(401).json({error:'No autenticado.'});
  const client=await pool.connect();
  try { await replaceState(client,req.body||{},req.session.user.id); res.json({ok:true}); }
  catch(e){ console.error(e); res.status(e.httpStatus||500).json({ok:false,error:e.message}); }
  finally{client.release();}
});

app.use((req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));

async function reconcileSaleLinks() {
  const result = await pool.query(`
    UPDATE purchase_orders po
    SET sale_id = s.id
    FROM sales s
    WHERE po.sale_id IS NULL
      AND po.operation_number IS NOT NULL
      AND po.operation_number = s.operation_number
      AND (
        SELECT COUNT(*)
        FROM sales sx
        WHERE sx.operation_number = po.operation_number
      ) = 1
  `);

  if (result.rowCount) {
    console.log(
      'Vínculos OC-factura reconciliados automáticamente:',
      result.rowCount
    );
  }
}

async function startServer() {
  try {
    await purchaseOrderItemsReady;
    await accountsPayableReady;
    await saleItemsReady;
    await otherSalesReady;
    await salesControlReady;
    await tmCorrectionPrepareAudit();
    await tmTourRatesReady;
    await tmRatePrepareImport();
    await tmOCPrepareQuote();
    await reconcileSaleLinks();

    app.listen(port, () => {
      console.log(`Tour Manager escuchando en ${port}`);
    });

  } catch (e) {
    console.error(
      'ERROR CRITICO: no se pudo preparar la base de datos para iniciar:',
      e.message
    );

    process.exit(1);
  }
}

startServer();
