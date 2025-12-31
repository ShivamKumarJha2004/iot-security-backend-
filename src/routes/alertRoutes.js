const express = require('express');
const router = express.Router();
const {
    getAllAlerts,
    getAlertsByDevice,
    createAlert,
    updateAlertStatus,
    getAlertStats
} = require('../controllers/alertController');

router.get('/', getAllAlerts);
router.get('/stats', getAlertStats);
router.get('/device/:deviceId', getAlertsByDevice);
router.post('/', createAlert);
router.put('/:id', updateAlertStatus);

module.exports = router;
