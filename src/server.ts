import express from "express";

const app = express();
app.use(express.json());

app.post("/webhooks/payments", (req, res) => {
  console.log("Headers:", req.headers);
  console.log("Body:", req.body);
  res.sendStatus(200);
});

app.listen(3000, () => console.log("Listening on port 3000"));