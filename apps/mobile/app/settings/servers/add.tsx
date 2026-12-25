import { useLocalSearchParams } from "expo-router";
import { AddServerScreen } from "@/screens";

export default function AddServerRoute() {
  const params = useLocalSearchParams();
  return <AddServerScreen key={JSON.stringify(params)} />;
}
