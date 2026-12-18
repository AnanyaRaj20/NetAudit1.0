import net from 'node:net';

export interface ServiceSpec {
  name: string;
  port: number;
  greeting?: Buffer;
  reply?: Buffer;
}

const LAB_HOST = '127.0.0.1';

export const DEFAULT_SERVICES: ServiceSpec[] = [
  {
    name: 'ftp',
    port: 2121,
    greeting: Buffer.from('220 FTP server (vsFTPd 2.3.4) ready.\r\n', 'latin1'),
  },
  {
    name: 'ssh',
    port: 2222,
    greeting: Buffer.from('SSH-2.0-OpenSSH_9.6p1 Ubuntu-3\r\n', 'latin1'),
  },
  {
    name: 'telnet',
    port: 2323,
    greeting: Buffer.concat([
      Buffer.from([0xff, 0xfd, 0x18, 0xff, 0xfd, 0x20]),
      Buffer.from('Legacy Router\r\nlogin: ', 'latin1'),
    ]),
  },
  {
    name: 'smtp',
    port: 2525,
    greeting: Buffer.from('220 mail.lab.local ESMTP Postfix\r\n', 'latin1'),
  },
  {
    name: 'mysql',
    port: 3307,
    greeting: Buffer.from(
      'J\x00\x00\x00\x0a5.7.42-log\x00\x01\x00\x00\x00mysql_native_password\x00',
      'latin1',
    ),
  },
  {
    name: 'hidden-ftp',
    port: 8080,
    greeting: Buffer.from('220 ProFTPD 1.3.5 Server (Debian) ready.\r\n', 'latin1'),
  },
  {
    name: 'http',
    port: 8081,
    reply: Buffer.from('HTTP/1.1 200 OK\r\nServer: nginx/1.24.0\r\n\r\n', 'latin1'),
  },
  {
    name: 'ssh-alt',
    port: 9022,
    greeting: Buffer.from('SSH-2.0-OpenSSH_9.6\r\n', 'latin1'),
  },
];

export class DemoLab {
  private specs: ServiceSpec[];
  private servers: net.Server[] = [];
  public ports: Record<string, number> = {};
  public skipped: Record<string, number> = {};

  constructor(specs: ServiceSpec[] = DEFAULT_SERVICES) {
    this.specs = specs;
  }

  async start(): Promise<void> {
    if (this.servers.length > 0) return;
    for (const spec of this.specs) {
      try {
        const server = await this.listenSpec(spec);
        const addr = server.address();
        const boundPort = typeof addr === 'object' && addr ? addr.port : spec.port;
        this.servers.push(server);
        this.ports[spec.name] = boundPort;
      } catch {
        this.skipped[spec.name] = spec.port;
      }
    }
  }

  private listenSpec(spec: ServiceSpec): Promise<net.Server> {
    return new Promise((resolve, reject) => {
      const server = net.createServer((socket) => {
        socket.setTimeout(2000);
        socket.on('error', () => {
          socket.destroy();
        });
        socket.on('timeout', () => {
          socket.destroy();
        });

        if (spec.greeting && spec.greeting.length > 0) {
          socket.write(spec.greeting, () => {
            if (!spec.reply) {
              socket.end();
            }
          });
        }

        if (spec.reply && spec.reply.length > 0) {
          let replied = false;
          socket.on('data', () => {
            if (replied) return;
            replied = true;
            socket.write(spec.reply!, () => {
              socket.end();
            });
          });
        }
      });

      const onError = (err: Error) => {
        server.removeListener('listening', onListening);
        reject(err);
      };
      const onListening = () => {
        server.removeListener('error', onError);
        resolve(server);
      };

      server.once('error', onError);
      server.once('listening', onListening);
      server.listen(spec.port, LAB_HOST);
    });
  }

  async stop(): Promise<void> {
    const active = this.servers;
    this.servers = [];
    this.ports = {};
    this.skipped = {};
    await Promise.all(
      active.map(
        (srv) =>
          new Promise<void>((resolve) => {
            srv.close(() => resolve());
          }),
      ),
    );
  }
}
