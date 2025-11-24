const express = require('express');
const cors = require('cors');
require('dotenv').config();

const app = express();
app.use(cors());
app.use(express.json());

const scannerService = require('./scannerService');


app.get('/health', (req, res) => {
  res.json({ status: 'ok', message: 'API is running!' });
});

app.post('/api/scan', async (req, res) => {
  try {
    const { url } = req.body;
    if (!url) {
      return res.status(400).json({ error: 'URL is required' });
    }
    
    console.log(`🔍 Scanning: ${url}`);
    const result = await scannerService.performCompleteScan(url);
    console.log(`✅ Score: ${result.finalScore}/100`);
    
    res.json(result);
  } catch (error) {
    console.error('Error:', error.message);
    res.status(500).json({ error: 'Scan failed' });
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`\n🛡️  Phishing Guard API running on port ${PORT}\n`);
});