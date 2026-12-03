const ViewYarnDesk = {
  emits: ["msg"],
  data() {
    return {
      lots: [],
      spools: [],
      editForms: {},
      form: { lot_code: "", fiber: "PA6", denier: 1000, note: "" },
      spoolForm: { lot_id: null, spool_code: "", residual_m: 1000, rack_bay: "" },
    };
  },
  async mounted() {
    await this.reload();
  },
  methods: {
    async reload() {
      try {
        const r = await RopeApi.yarnLots();
        this.lots = r.items || [];
        const s = await RopeApi.spools();
        this.spools = s.items || [];
        // 每行一份编辑草稿；锁定行的草稿只用于只读展示，禁用闸门绑定 l.locked。
        const forms = {};
        for (const l of this.lots) {
          forms[l.id] = { fiber: l.fiber, denier: l.denier };
        }
        this.editForms = forms;
      } catch (e) {
        this.$emit("msg", e.message);
      }
    },
    async createLot() {
      try {
        await RopeApi.yarnCreate(this.form);
        this.$emit("msg", "已建批（未锁定，可改纤度与纤维）");
        await this.reload();
      } catch (e) {
        this.$emit("msg", e.message);
      }
    },
    async lockLot(id) {
      try {
        await RopeApi.yarnLock(id);
        this.$emit("msg", "配组已锁定：此后纤度与纤维种类只读");
        await this.reload();
      } catch (e) {
        this.$emit("msg", e.message);
      }
    },
    async saveMeta(l) {
      const f = this.editForms[l.id] || {};
      try {
        // 正式写口；后端在同一事务内复核锁定戳，锁定批返回 400。
        await RopeApi.yarnPatch(l.id, {
          fiber: f.fiber,
          denier: Number(f.denier),
        });
        this.$emit("msg", `批 ${l.lot_code} 配组元数据已更新`);
        await this.reload();
      } catch (e) {
        this.$emit("msg", e.message);
        // 拒改后把草稿回滚为批档正式值，页面不得残留攻击值形成假绿/假账。
        this.editForms[l.id] = { fiber: l.fiber, denier: l.denier };
      }
    },
    async addSpool() {
      try {
        await RopeApi.spoolAdd({
          ...this.spoolForm,
          lot_id: Number(this.spoolForm.lot_id),
          residual_m: Number(this.spoolForm.residual_m),
        });
        this.$emit("msg", "纱锭已加入");
        await this.reload();
      } catch (e) {
        this.$emit("msg", e.message);
      }
    },
  },
  template: `
  <div>
    <div class="panel">
      <h2>纱锭配组</h2>
      <p class="hint">口径：配组锁定后，纤度与纤维种类只读；如需改口只能新开批。锁定状态以批档锁定戳为准，页面禁用只是同源镜像，后端事务才是闸门。</p>
      <div class="row">
        <label>批号<input v-model="form.lot_code"/></label>
        <label>纤维<select v-model="form.fiber"><option>PA6</option><option>PET</option><option>PP</option><option>HMPE</option><option>ARAMID</option></select></label>
        <label>纤度<input type="number" v-model.number="form.denier"/></label>
        <label>备注<input v-model="form.note"/></label>
        <button class="btn" @click="createLot">新建批</button>
      </div>
      <table>
        <thead><tr><th>批号</th><th>纤维种类</th><th>纤度</th><th>锁定戳 / 状态</th><th>锭数</th><th>余长</th><th>配组元数据</th></tr></thead>
        <tbody>
          <tr v-for="l in lots" :key="l.id" :class="{ 'row-locked': l.locked }">
            <td>{{ l.lot_code }}</td>
            <td>
              <select v-model="editForms[l.id].fiber" :disabled="l.locked" class="meta-input">
                <option>PA6</option><option>PET</option><option>PP</option><option>HMPE</option><option>ARAMID</option>
              </select>
            </td>
            <td>
              <input type="number" v-model.number="editForms[l.id].denier" :disabled="l.locked" class="meta-input"/>
            </td>
            <td>
              <span class="tag" :class="l.locked ? 'sealed' : 'open'">{{ l.locked ? '已锁·只读' : '未锁·可改' }}</span>
              <div class="stamp" v-if="l.locked">锁定戳 {{ l.locked_at || '—' }}</div>
            </td>
            <td>{{ l.spool_count }}</td><td>{{ l.total_residual_m }}</td>
            <td>
              <button class="btn" @click="saveMeta(l)" :disabled="l.locked">保存纤度/纤维</button>
              <button class="btn secondary" v-if="!l.locked" @click="lockLot(l.id)">锁定配组</button>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="panel">
      <h2>加纱锭</h2>
      <div class="row">
        <label>批
          <select v-model="spoolForm.lot_id">
            <option :value="null">选择</option>
            <option v-for="l in lots" :key="l.id" :value="l.id">{{ l.lot_code }}{{ l.locked ? '（已锁）' : '' }}</option>
          </select>
        </label>
        <label>锭号<input v-model="spoolForm.spool_code"/></label>
        <label>余长米<input type="number" v-model.number="spoolForm.residual_m"/></label>
        <label>货位<input v-model="spoolForm.rack_bay"/></label>
        <button class="btn" @click="addSpool">加入</button>
      </div>
      <table>
        <thead><tr><th>锭号</th><th>批</th><th>余长</th><th>状态</th><th>货位</th></tr></thead>
        <tbody>
          <tr v-for="s in spools" :key="s.id">
            <td>{{ s.spool_code }}</td><td>{{ s.lot_id }}</td><td>{{ s.residual_m }}</td><td>{{ s.status }}</td><td>{{ s.rack_bay }}</td>
          </tr>
        </tbody>
      </table>
    </div>
  </div>`,
};
