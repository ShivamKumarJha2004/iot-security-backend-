const express = require('express');
const router = express.Router();
const {
    receiveIoTData,
    receiveN8nResponse,
    getAllLogs,
    getAnalytics
} = require('../controllers/logController');

// Main endpoint for receiving IoT data (from n8n or Python agent)
router.post('/iot', receiveIoTData);

// Endpoint for receiving n8n webhook response (agentic AI response)
router.post('/n8n-response', receiveN8nResponse);

// Get security logs
router.get('/', getAllLogs);

// Get analytics data
router.get('/analytics', getAnalytics);

module.exports = router;
