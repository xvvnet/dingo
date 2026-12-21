// Delay delivery inside the app so the headless native bridge can serve subsequent calls.
import { Dingo } from "dingo-native";
import { startMobile } from "./src/mobile/App";

const delay = () => new Promise<void>((resolve) => setTimeout(resolve, 1000));
const update = Dingo.androidUpdate;
const request = Dingo.request;
let firstStatus = true;
let firstProduct = true;

Dingo.androidUpdate = async (step) => {
  const reply = update(step);
  if (step === "status" && firstStatus) {
    firstStatus = false;
    await delay();
  }
  return reply;
};

Dingo.request = async (input) => {
  const reply = request(input);
  if (input.action === "productInfo" && firstProduct) {
    firstProduct = false;
    await delay();
  }
  return reply;
};

startMobile();
