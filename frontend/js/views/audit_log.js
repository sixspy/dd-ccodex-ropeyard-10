const ViewAuditLog = {
  emits: ["msg"],
  data() {
    return { items: [] };
  },
  async mounted() {
    try {
      this.items = (await RopeApi.audit()).items || [];
    } catch (e) {
      this.$emit("msg", e.message);
    }
  },
  template: `
  <div class="panel">
    <h2>操作审计</h2>
    <p class="hint">锁定后改纤 / 改纤维被拦截时，会留下 <code>lock_meta_denied</code> 拒改审计（红色行），详情含锁定戳与旧值/企图值，可与纱锭配组页账实对账。</p>
    <table>
      <thead><tr><th>时间</th><th>操作者</th><th>动作</th><th>对象</th><th>详情</th></tr></thead>
      <tbody>
        <tr v-for="a in items" :key="a.id" :class="{ 'audit-denied': a.action === 'lock_meta_denied' }">
          <td>{{ a.at }}</td>
          <td>{{ a.actor }}</td>
          <td><span class="tag" :class="a.action === 'lock_meta_denied' ? 'bad' : ''">{{ a.action }}</span></td>
          <td>{{ a.entity }}</td>
          <td>{{ a.detail }}</td>
        </tr>
      </tbody>
    </table>
  </div>`,
};
