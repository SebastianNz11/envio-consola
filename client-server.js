import net from "net";
import fs from "fs";
import crypto from "crypto";
import path from "path";
import readline from "readline";
import { exec } from "child_process";

const PORT = 5000;
const PASS = process.env.PASSPHRASE || "clave123"; // clave compartida

function log(msg) {
  const t = new Date().toISOString() + " - " + msg + "\n";
  fs.appendFileSync("hybrid.log", t);
  console.log(msg);
}

function deriveKey(pass) {
  return crypto.scryptSync(pass, "fixed_salt_cli_prototype", 32);
}

function encryptBuffer(plainBuffer, filename, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const encrypted = Buffer.concat([cipher.update(plainBuffer), cipher.final()]);
  const tag = cipher.getAuthTag();

  const header = {
    filename,
    origSize: plainBuffer.length,
    cipherSize: encrypted.length,
    iv: iv.toString("hex"),
    tag: tag.toString("hex"),
  };
  const headerStr = JSON.stringify(header);
  const headerBuf = Buffer.from(headerStr);

  const headerLenBuf = Buffer.alloc(4);
  headerLenBuf.writeUInt32BE(headerBuf.length, 0);

  return Buffer.concat([headerLenBuf, headerBuf, encrypted]);
}

function decryptBuffer(data, key) {
  const headerLen = data.readUInt32BE(0);
  const headerBuf = data.slice(4, 4 + headerLen);
  const header = JSON.parse(headerBuf.toString());

  const encrypted = data.slice(4 + headerLen);
  const iv = Buffer.from(header.iv, "hex");
  const tag = Buffer.from(header.tag, "hex");

  const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
  decipher.setAuthTag(tag);

  const plain = Buffer.concat([decipher.update(encrypted), decipher.final()]);

  return { plain, filename: header.filename };
}

// === SERVIDOR (recibe archivos) ===
function startServer() {
  const key = deriveKey(PASS);
  const server = net.createServer((socket) => {
    let chunks = [];

    socket.on("data", (data) => {
      chunks.push(data);
    });

    socket.on("end", () => {
      try {
        const buffer = Buffer.concat(chunks);
        const { plain, filename } = decryptBuffer(buffer, key);
        fs.writeFileSync("recv_" + filename, plain);
        log(`[RECV] Archivo recibido y guardado como recv_${filename}`);
        socket.write("Archivo recibido OK\n");
      } catch (err) {
        log("[ERROR] Fallo al descifrar: " + err.message);
        socket.write("Error al procesar archivo\n");
      }
    });
  });

  server.listen(PORT, "0.0.0.0", () => {
    log(`Servidor escuchando en todas las interfaces en puerto ${PORT}`);
  });
}

// === CLIENTE (envía archivos) ===
async function enviarArchivo(ipDestino, filePath) {
  const key = deriveKey(PASS);
  const plain = await fs.promises.readFile(filePath);
  const filename = path.basename(filePath);
  const message = encryptBuffer(plain, filename, key);

  const client = net.createConnection({ host: ipDestino, port: PORT }, () => {
    log(`Conectado a ${ipDestino}:${PORT}, enviando ${filename}`);
    client.write(message);
    client.end();
  });

  client.on("data", (data) => {
    log("Respuesta: " + data.toString());
  });

  client.on("error", (err) => {
    log(`Error al conectar con ${ipDestino}: ${err.message}`);
  });
}

// === FUNCIONES PARA DETECTAR IPs ACTIVAS ===
const posiblesIPs = [
  "192.168.20.100",
  "192.168.20.101",
  "192.168.20.102",
  "192.168.20.103",
  "192.168.20.104",
  "192.168.20.105",
  "192.168.20.106",
];

function ping(ip) {
  return new Promise((resolve) => {
    exec(`ping -n 1 -w 100 ${ip}`, (err, stdout) => {
      resolve(stdout.includes("TTL="));
    });
  });
}

async function detectarActivos() {
  const activos = [];
  for (const ip of posiblesIPs) {
    if (await ping(ip)) activos.push(ip);
  }
  return activos;
}

// === INTERFAZ CLI ===
const rl = readline.createInterface({
  input: process.stdin,
  output: process.stdout,
});

// Arrancar servidor local
startServer();

(async () => {
  console.log("Detectando dispositivos activos...");
  const activos = await detectarActivos();
  if (activos.length === 0) {
    console.log("No se detectaron dispositivos activos.");
    rl.close();
    return;
  }

  console.log("=== Dispositivos activos ===");
  activos.forEach((ip, i) => {
    console.log(`${i + 1}. ${ip}`);
  });

  rl.question("Selecciona el número del dispositivo destino: ", (num) => {
    const idx = parseInt(num) - 1;
    if (idx < 0 || idx >= activos.length) {
      console.log("Selección inválida");
      rl.close();
      return;
    }
    rl.question("Ruta del archivo a enviar: ", (filePath) => {
      enviarArchivo(activos[idx], filePath).then(() => rl.close());
    });
  });
})();
