<script lang="ts">
  import type { SensorStatus, TrustedProfiles } from "$lib/api";
  import * as Card from "$lib/components/ui/card";
  import * as Table from "$lib/components/ui/table";
  import { ppm } from "$lib/format";
  import { poll } from "$lib/poll.svelte";

  const sensor = poll<SensorStatus>(() => "/sensor");
  const trusted = poll<TrustedProfiles>(() => "/trusted-profiles", 30_000);
</script>

<div class="grid gap-4">
  <Card.Root>
    <Card.Header>
      <Card.Title>Sensor</Card.Title>
      <Card.Description>{sensor.data?.detail ?? sensor.error ?? "Loading…"}</Card.Description>
    </Card.Header>
    {#if sensor.data?.status}
      <Card.Content>
        <pre class="bg-muted overflow-x-auto rounded-md p-3 text-xs">{JSON.stringify(sensor.data.status, null, 2)}</pre>
      </Card.Content>
    {/if}
  </Card.Root>

  <Card.Root>
    <Card.Header>
      <Card.Title>Trusted profiles</Card.Title>
      <Card.Description>{trusted.data?.error ?? trusted.data?.path ?? trusted.error ?? "Loading…"}</Card.Description>
    </Card.Header>
    <Card.Content>
      <Table.Root>
        <Table.Header>
          <Table.Row>
            <Table.Head>SSID</Table.Head>
            <Table.Head>BSSID</Table.Head>
            <Table.Head>Frames</Table.Head>
            <Table.Head>Clock skew</Table.Head>
          </Table.Row>
        </Table.Header>
        <Table.Body>
          {#each trusted.data?.profiles ?? [] as profile (profile.bssid)}
            <Table.Row>
              <Table.Cell>{profile.ssid}</Table.Cell>
              <Table.Cell class="font-mono">{profile.bssid}</Table.Cell>
              <Table.Cell>{profile.frames}</Table.Cell>
              <Table.Cell>{ppm(profile.clock_skew_ppm)}</Table.Cell>
            </Table.Row>
          {/each}
        </Table.Body>
      </Table.Root>
    </Card.Content>
  </Card.Root>
</div>
