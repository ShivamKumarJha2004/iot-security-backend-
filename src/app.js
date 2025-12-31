require('dotenv').config();
const express = require('express');
const mongoose = require('mongoose');
const cors = require('cors');
const http = require('http');
const { Server } = require('socket.io');

// Import routes
const deviceRoutes = require('./routes/deviceRoutes');
const alertRoutes = require('./routes/alertRoutes');
const logRoutes = require('./routes/logRoutes');

const app = express();
const server = http.createServer(app);

// Socket.io setup for real-time updates
const io = new Server(server, {
    cors: {
        origin: '*',
        methods: ['GET', 'POST']
    }
});

// Middleware
app.use(cors());
app.use(express.json());

// Attach io to request for controllers to use
app.use((req, res, next) => {
    req.io = io;
    next();
});

// Routes
app.use('/api/devices', deviceRoutes);
app.use('/api/alerts', alertRoutes);
app.use('/api/logs', logRoutes);

// Health check endpoint
app.get('/api/health', (req, res) => {
    res.json({
        status: 'ok',
        timestamp: new Date().toISOString(),
        mongodb: mongoose.connection.readyState === 1 ? 'connected' : 'disconnected'
    });
});

// Root endpoint with API info
app.get('/', (req, res) => {
    res.json({
        name: 'Agentic IoT Security API',
        version: '1.0.0',
        endpoints: {
            devices: '/api/devices',
            alerts: '/api/alerts',
            logs: '/api/logs',
            iotData: '/api/logs/iot',
            analytics: '/api/logs/analytics',
            health: '/api/health'
        }
    });
});

// Socket.io connection handling
io.on('connection', (socket) => {
    console.log(`🔌 Client connected: ${socket.id}`);

    socket.on('disconnect', () => {
        console.log(`❌ Client disconnected: ${socket.id}`);
    });

    // Join device room for targeted updates
    socket.on('joinDevice', (deviceId) => {
        socket.join(`device:${deviceId}`);
        console.log(`📱 Socket ${socket.id} joined device: ${deviceId}`);
    });
});

// MongoDB Connection
const MONGODB_URI = process.env.MONGODB_URI || 'mongodb://localhost:27017/agentic-iot';

mongoose.connect(MONGODB_URI)
    .then(() => {
        console.log('✅ Connected to MongoDB');
    })
    .catch((err) => {
        console.error('❌ MongoDB connection error:', err);
    });

// Start server
const PORT = process.env.PORT || 5000;

server.listen(PORT, () => {
    console.log(`
╔════════════════════════════════════════════════════════╗
║     🛡️  Agentic IoT Security Backend Server 🛡️         ║
╠════════════════════════════════════════════════════════╣
║  Server running on: http://localhost:${PORT}              ║
║  MongoDB: ${MONGODB_URI.substring(0, 40)}...   ║
║  Socket.io: Enabled                                    ║
╚════════════════════════════════════════════════════════╝
  `);
});

module.exports = { app, server, io };
