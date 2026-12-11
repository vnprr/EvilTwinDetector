<script lang="ts">
  import type { AccessPoint } from "$lib/api";
  import VerdictBadge from "$lib/components/VerdictBadge.svelte";
  import { Badge } from "$lib/components/ui/badge";
  import * as Card from "$lib/components/ui/card";
  import * as Table from "$lib/components/ui/table";
  import { byVerdict, dbm, ppm, ssid } from "$lib/format";
  import { poll } from "$lib/poll.svelte";

  const aps = poll<AccessPoint[]>(() => "/aps");
  const sorted = $derived([...(aps.data ?? [])].sort((a, b) => byVerdict(a, b) || a.ssid.localeCompare(b.ssid)));
</script>

<Card.Root>
  <Card.Header>
    <Card.Title>Access points</Card.Title>
    <Card.Description>Every AP the sensor heard, most serious verdict first.</Card.Description>
  </Card.Header>
  <Card.Content>
    {#if aps.error}
      <p class="text-destructive text-sm">{aps.error}</p>
    {:else if sorted.length === 0}
      <p class="text-muted-foreground text-sm">No access points yet.</p>
    {:else}
      <Table.Root>
        <Table.Header>
          <Table.Row>
            <Table.Head>Status</Table.Head>
            <Table.Head>SSID</Table.Head>
            <Table.Head>BSSID</Table.Head>
            <Table.Head>Channel</Table.Head>
            <Table.Head>RSSI</Table.Head>
            <Table.Head>Clock skew</Table.Head>
            <Table.Head>Frames</Table.Head>
            <Table.Head>Trusted</Table.Head>
          </Table.Row>
        </Table.Header>
        <Table.Body>
          {#each sorted as ap (ap.bssid)}
            <Table.Row>
              <Table.Cell class="space-x-1">
                <VerdictBadge verdict={ap.status} />
                {#if ap.role === "target"}<Badge variant="outline">under attack</Badge>{/if}
              </Table.Cell>
              <Table.Cell class="font-medium">{ssid(ap.ssid)}</Table.Cell>
              <Table.Cell class="font-mono">{ap.bssid}</Table.Cell>
              <Table.Cell>{ap.channels.join(", ") || "–"}</Table.Cell>
              <Table.Cell>{dbm(ap.avg_rssi_dbm)}</Table.Cell>
              <Table.Cell>{ppm(ap.clock_skew_ppm)}</Table.Cell>
              <Table.Cell>{ap.frames}</Table.Cell>
              <Table.Cell>{ap.trusted ? "yes" : ""}</Table.Cell>
            </Table.Row>
          {/each}
        </Table.Body>
      </Table.Root>
    {/if}
  </Card.Content>
</Card.Root>
