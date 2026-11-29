-- Keep each old producer paused when a different application starts playing.
-- Bound proxies distinguish streams even when PipeWire reuses a global id.
local session = (...):parse().session
local graph = ObjectManager { Interest { type = "node" }, Interest { type = "link" } }
local sink, held = nil, {}
local function release(node)
  if node:get_active_features() & Feature.Proxy.BOUND ~= 0 and
      node.properties["pulse.corked"] ~= "true" and node.state == "running" then
    node:send_command("Start")
  end
end

local function update()
  if not sink then
    for node in graph:iterate { type = "node" } do
      if node.properties["airpods.handoff.session"] == session then
        sink = node
        node:connect("notify::properties", update)
        break
      end
    end
    if not sink then return end
  end
  if sink:get_active_features() & Feature.Proxy.BOUND == 0 then
    for _, node in pairs(held) do release(node) end
    Core.sync(function() Core.quit() end)
    return
  end
  local wanted, linked, elsewhere = {}, {}, {}
  for serial in (sink.properties["airpods.handoff.paused"] or ""):gmatch("%d+") do
    wanted[serial] = true
  end
  for link in graph:iterate { type = "link" } do
    local p = link.properties
    local output = tonumber(p["link.output.node"])
    if tonumber(p["link.input.node"]) == sink["bound-id"] then
      linked[output] = true
    else
      elsewhere[output] = true
    end
  end
  for serial, node in pairs(held) do
    if not wanted[serial] or not linked[node["bound-id"]] or elsewhere[node["bound-id"]] then
      release(node)
      held[serial] = nil
    end
  end
  for node in graph:iterate { type = "node" } do
    local p, id = node.properties, node["bound-id"]
    local serial = p["object.serial"]
    if wanted[serial] and not held[serial] and linked[id] and not elsewhere[id]
        and p["media.class"] == "Stream/Output/Audio" and p["pulse.corked"] ~= "true" then
      node:send_command("Pause")
      held[serial] = node
    end
  end
end

graph:connect("objects-changed", update)
graph:activate()
-- The sink can disappear during helper startup.
Core.timeout_add(3000, function()
  if not sink then Core.quit() end
  return false
end)
