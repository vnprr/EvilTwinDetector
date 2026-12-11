<script lang="ts">
  import { API } from "$lib/api";
  import * as Tabs from "$lib/components/ui/tabs";
  import AccessPoints from "./views/AccessPoints.svelte";
  import Alerts from "./views/Alerts.svelte";
  import System from "./views/System.svelte";
</script>

<main class="mx-auto max-w-6xl space-y-6 p-6">
  <header>
    <h1 class="text-2xl font-semibold">WiGuard</h1>
    <p class="text-muted-foreground text-sm">Passive Evil Twin detector · read-only view of {API}</p>
  </header>

  <Tabs.Root value="alerts">
    <Tabs.List>
      <Tabs.Trigger value="alerts">Open alerts</Tabs.Trigger>
      <Tabs.Trigger value="aps">Access points</Tabs.Trigger>
      <Tabs.Trigger value="resolved">Resolved</Tabs.Trigger>
      <Tabs.Trigger value="system">System</Tabs.Trigger>
    </Tabs.List>
    <Tabs.Content value="alerts"><Alerts status="open" /></Tabs.Content>
    <Tabs.Content value="aps"><AccessPoints /></Tabs.Content>
    <Tabs.Content value="resolved"><Alerts status="resolved" /></Tabs.Content>
    <Tabs.Content value="system"><System /></Tabs.Content>
  </Tabs.Root>
</main>
