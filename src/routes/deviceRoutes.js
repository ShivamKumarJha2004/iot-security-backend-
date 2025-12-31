const express = require('express');
const router = express.Router();
const {
    getAllDevices,
    getDevice,
    registerDevice,
    updateDeviceStatus,
    deleteDevice
} = require('../controllers/deviceController');

router.get('/', getAllDevices);
router.get('/:id', getDevice);
router.post('/', registerDevice);
router.put('/:id', updateDeviceStatus);
router.delete('/:id', deleteDevice);

module.exports = router;
