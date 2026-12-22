import path from 'path';
import * as grpc from '@grpc/grpc-js';
import * as protoLoader from '@grpc/proto-loader';
import { env } from './config/env';
import { instrument } from './observability/grpc';
import { Authcontroller } from './controller/authController';
import { logger } from './observability/logger';

const authController = new Authcontroller();

// proto/ sits at the repo root, one level above both src/ and dist/.
const PROTO_PATH = path.resolve(__dirname, '../proto/auth.proto');

const packageDef = protoLoader.loadSync(PROTO_PATH, {
  keepCase: true,
  longs: String,
  enums: String,
  defaults: true,
  oneofs: true,
});

// eslint-disable-next-line @typescript-eslint/no-explicit-any
const grpcObject = grpc.loadPackageDefinition(packageDef) as any;
const serviceDef = grpcObject.auth?.Auth?.service;
if (!serviceDef) {
  logger.error('Failed to load the Auth service from auth.proto');
  process.exit(1);
}

const server = new grpc.Server();

server.addService(
  serviceDef,
  instrument({
    RefreshToken: authController.refreshToken,
    IsAuthenticated: authController.isAuthenticated,
  }),
);

async function start(): Promise<void> {
  const address = `${env.GRPC_HOST}:${env.GRPC_PORT}`;
  await new Promise<void>((resolve, reject) => {
    server.bindAsync(address, grpc.ServerCredentials.createInsecure(), (err) =>
      err ? reject(err) : resolve(),
    );
  });
  logger.info(`Auth-Service gRPC server listening on ${address}`);
}

async function shutdown(signal: string): Promise<void> {
  logger.info(`${signal} received, shutting down Auth-Service`);
  setTimeout(() => process.exit(1), 10_000).unref();
  try {
    await new Promise<void>((resolve) => server.tryShutdown(() => resolve()));
    process.exit(0);
  } catch (err) {
    logger.error('Error during shutdown:', err);
    process.exit(1);
  }
}

process.on('SIGTERM', () => void shutdown('SIGTERM'));
process.on('SIGINT', () => void shutdown('SIGINT'));

start().catch((err) => {
  logger.error('Failed to start Auth-Service:', err);
  process.exit(1);
});
